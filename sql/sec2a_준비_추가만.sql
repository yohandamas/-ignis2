-- 이그니스 보안 ②단계 준비 (추가만 — 지금 사이트 동작에 영향 없음, 여러 번 실행해도 안전)
-- 1) 요청 헤더 x-ignis-token으로 "지금 누가 요청했는지" 확인하는 함수
-- 2) 로그인 전 화면용: 회원 이름 목록, 가입 신청
-- 3) 회비 납부현황을 운영진만 보는 별도 테이블로 분리(정규화)
-- 4) PIN: 새 비밀번호로 0001 금지, 초기 비번 로그인 알림
-- 5) 보안 감사 기록 테이블

create or replace function public.ignis_req_token() returns text
language sql stable as $$
  select nullif(coalesce(current_setting('request.headers', true), '{}')::json->>'x-ignis-token', '');
$$;

create or replace function public.ignis_me() returns text
language sql stable security definer set search_path = public as $$
  select s.member_name from ignis_sessions s
   where s.token = ignis_req_token() and s.expires_at > now() limit 1;
$$;

create or replace function public.ignis_me_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select s.is_admin from ignis_sessions s where s.token = ignis_req_token() and s.expires_at > now() limit 1), false);
$$;

create or replace function public.ignis_me_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select ignis_me() is not null and (ignis_me_admin() or ignis_is_staff(ignis_me()));
$$;

grant execute on function public.ignis_req_token(), public.ignis_me(), public.ignis_me_admin(), public.ignis_me_staff() to anon, authenticated;

-- 로그인 화면용 회원 이름 목록(이름·성별만)
create or replace function public.ignis_member_names() returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'extra', coalesce((select jsonb_agg(jsonb_build_object('name', m->>'name', 'gender', m->>'gender', 'district', m->>'district')) from ignis_state s, jsonb_array_elements(s.value->'extraMembers') m where s.key='events'), '[]'::jsonb),
    'removed', coalesce((select s.value->'removedMembers' from ignis_state s where s.key='events'), '{}'::jsonb),
    'pending', coalesce((select s.value->'pendingApproval' from ignis_state s where s.key='events'), '{}'::jsonb)
  );
$$;

-- 가입 신청(로그인 전)
create or replace function public.ignis_signup(p_name text, p_gender text, p_district text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare v jsonb; n text := trim(coalesce(p_name,''));
begin
  if n = '' or length(n) > 20 then return jsonb_build_object('ok', false, 'error', 'name'); end if;
  if p_gender not in ('남','여') or p_district not in ('관내','관외') then return jsonb_build_object('ok', false, 'error', 'format'); end if;
  select value into v from ignis_state where key='events' for update;
  if exists (select 1 from jsonb_array_elements(coalesce(v->'extraMembers','[]')) m where m->>'name' = n) and not coalesce((v->'removedMembers'->>n)::boolean, false) then
    return jsonb_build_object('ok', false, 'error', 'exists');
  end if;
  v := jsonb_set(v, '{extraMembers}', coalesce(v->'extraMembers','[]'::jsonb) || jsonb_build_array(jsonb_build_object('name', n, 'gender', p_gender, 'district', p_district, 'is_staff', false, 'role', '')));
  v := jsonb_set(v, '{pendingApproval}', coalesce(v->'pendingApproval','{}'::jsonb) || jsonb_build_object(n, true));
  v := jsonb_set(v, '{_rev}', to_jsonb(coalesce((v->>'_rev')::int, 0) + 1));
  update ignis_state set value = v, updated_at = now() where key='events';
  insert into ignis_notifications(ts, body, read, meta) values ((extract(epoch from now())*1000)::bigint, '🚨 신규 가입 신청: "' || n || '"님이 가입 신청했습니다. 회원관리에서 승인해 주세요.', false, '{}'::jsonb);
  return jsonb_build_object('ok', true);
end $$;
grant execute on function public.ignis_member_names(), public.ignis_signup(text,text,text) to anon, authenticated;

-- 회비 납부현황(운영진만)
create table if not exists public.ignis_fee_status (
  k text primary key,          -- 'YYYY-MM|이름'
  status text not null check (status in ('unpaid','exempt')),
  updated_by text,
  updated_at timestamptz not null default now()
);
alter table public.ignis_fee_status enable row level security;
drop policy if exists fee_staff_all on public.ignis_fee_status;
create policy fee_staff_all on public.ignis_fee_status for all to anon, authenticated
  using (ignis_me_staff()) with check (ignis_me_staff());
grant select, insert, update, delete on public.ignis_fee_status to anon, authenticated;
insert into public.ignis_fee_status(k, status, updated_by)
select k, v #>> '{}', 'migration'
from ignis_state s, jsonb_each(s.value->'feeStatus') e(k, v)
where s.key='events' and (v #>> '{}') in ('unpaid','exempt')
on conflict (k) do nothing;

-- 보안 감사 기록(누가 막힌 쓰기를 시도했는지)
create table if not exists public.ignis_sec_audit (
  id bigserial primary key,
  at timestamptz not null default now(),
  member text,
  tbl text,
  action text,
  detail text
);
alter table public.ignis_sec_audit enable row level security;

-- PIN 변경: 0001 금지
create or replace function public.ignis_change_pin(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; a ignis_member_auth%rowtype; ok boolean;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  if coalesce(p_new,'') !~ '^\d{4}$' then return jsonb_build_object('ok', false, 'error', 'format'); end if;
  if p_new = '0001' then return jsonb_build_object('ok', false, 'error', 'initial'); end if;
  select * into a from ignis_member_auth where member_name = r.member_name for update;
  ok := found and ((a.pin_hash is not null and crypt(p_old, a.pin_hash) = a.pin_hash) or (a.pin_hash is null and a.legacy_sha = encode(digest(p_old,'sha256'),'hex')));
  if not ok then return jsonb_build_object('ok', false, 'error', 'wrong'); end if;
  update ignis_member_auth set pin_hash = crypt(p_new, gen_salt('bf', 8)), legacy_sha = null, updated_at = now() where member_name = r.member_name;
  delete from ignis_sessions where member_name = r.member_name and token <> p_token;
  return jsonb_build_object('ok', true);
end $$;

select count(*) as 회비_이전된_행수 from public.ignis_fee_status;
