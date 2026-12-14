-- 이그니스 보안 보강 sec2c (v231) — 12/14 배포 직후 sec2b(잠금) 전에 실행. 여러 번 실행해도 안전.
-- GPT 교차점검(12/07) 반영 + 힘찬님 결정:
--   ① 0001 일괄 첫 로그인 폐지 → 12/14 "공용 임시 비밀번호 + 사용기간(기본 12/31)" 전원 재설정, 이후엔 운영진 개별 임시 비밀번호
--   ② 회원 목록에 없는 이름은 로그인 불가(전원 재설정 때 회원 목록으로 등록)
--   ③ 틀린 비밀번호 대입 → 누적 실패에 따라 1분 → 15분 → 1시간 잠금
--   ④ AI관리자 댓글은 서버 함수로만 작성 + 서버 중복 차단 + 실행한 회원 기록
-- 12/7 실DB 리허설(적용 후 자동 롤백) 통과: 임시 PIN 1~22 항목 / 공용 PIN 1~16 항목

begin;

alter table public.ignis_member_auth add column if not exists must_change boolean not null default false;
alter table public.ignis_member_auth add column if not exists total_fails int not null default 0;

create or replace function public.ignis_gen_pin() returns text
language plpgsql volatile set search_path = public, extensions as $$
declare p text; b bytea;
begin
  loop
    b := gen_random_bytes(2);
    p := lpad(((get_byte(b,0) * 256 + get_byte(b,1)) % 10000)::text, 4, '0');
    exit when p !~ '^(\d)\1{3}$' and p not in ('0001','1234','4321','0123','1004','2580');
  end loop;
  return p;
end $$;
revoke all on function public.ignis_gen_pin() from public, anon, authenticated;

create or replace function public.ignis_issue_one(p_target text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare p text := ignis_gen_pin();
begin
  insert into ignis_member_auth(member_name, pin_hash, legacy_sha, must_change, fail_count, total_fails, lock_until, updated_at)
  values (p_target, crypt(p, gen_salt('bf', 8)), null, true, 0, 0, null, now())
  on conflict (member_name) do update set pin_hash = excluded.pin_hash, legacy_sha = null, must_change = true,
    fail_count = 0, total_fails = 0, lock_until = null, updated_at = now();
  delete from ignis_sessions where member_name = p_target;
  return p;
end $$;
revoke all on function public.ignis_issue_one(text) from public, anon, authenticated;

-- 운영진: 회원 1명 개인 임시 비밀번호 발급(분실·기간 후). 번호는 응답에서만 보이고 DB엔 암호화 저장
create or replace function public.ignis_issue_temp_pin(p_token text, p_target text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record; t text := trim(coalesce(p_target,''));
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not (r.is_admin or r.is_staff) then return jsonb_build_object('ok', false, 'error', 'forbidden'); end if;
  if t = '' or length(t) > 20 then return jsonb_build_object('ok', false, 'error', 'name'); end if;
  insert into ignis_sec_audit(member, tbl, action, detail) values (r.member_name, 'ignis_member_auth', 'issue_pin', t);
  return jsonb_build_object('ok', true, 'name', t, 'pin', ignis_issue_one(t));
end $$;

-- 예전 이름 호환: 초기화 = 임시 비밀번호 발급
create or replace function public.ignis_reset_pin(p_token text, p_target text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin return ignis_issue_temp_pin(p_token, p_target); end $$;

-- 공용 임시 비밀번호(1개) + 사용 기간 — 테이블은 함수로만 접근
create table if not exists public.ignis_common_pin (
  id int primary key default 1 check (id = 1),
  pin_hash text, valid_until timestamptz, set_by text, set_at timestamptz default now());
alter table public.ignis_common_pin enable row level security;

create or replace function public.ignis_common_ok(p_pin text) returns boolean
language sql stable security definer set search_path = public, extensions as $$
  select exists(select 1 from ignis_common_pin where id = 1 and pin_hash is not null and valid_until > now() and crypt(p_pin, pin_hash) = pin_hash);
$$;
revoke all on function public.ignis_common_ok(text) from public, anon, authenticated;

-- 관리자 모드: 전원 재설정(공용 임시 비밀번호 + 마감일). 실행한 관리자 세션은 유지
create or replace function public.ignis_reset_all_common(p_token text, p_names text[], p_pin text, p_until timestamptz) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; n text; cnt int := 0;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not r.is_admin then return jsonb_build_object('ok', false, 'error', 'admin_only'); end if;
  if coalesce(p_pin,'') !~ '^\d{4}$' or p_pin = '0001' or p_pin ~ '^(\d)\1{3}$' or p_pin in ('1234','4321','0123') then return jsonb_build_object('ok', false, 'error', 'weak'); end if;
  if p_until is null or p_until <= now() or p_until > now() + interval '31 days' then return jsonb_build_object('ok', false, 'error', 'until'); end if;
  if coalesce(array_length(p_names,1),0) = 0 or array_length(p_names,1) > 200 then return jsonb_build_object('ok', false, 'error', 'count'); end if;
  insert into ignis_common_pin(id, pin_hash, valid_until, set_by, set_at) values (1, crypt(p_pin, gen_salt('bf', 8)), p_until, r.member_name, now())
  on conflict (id) do update set pin_hash = excluded.pin_hash, valid_until = excluded.valid_until, set_by = excluded.set_by, set_at = now();
  foreach n in array p_names loop
    n := trim(n);
    if n = '' or length(n) > 20 then continue; end if;
    insert into ignis_member_auth(member_name, pin_hash, legacy_sha, must_change, fail_count, total_fails, lock_until, updated_at)
    values (n, null, null, true, 0, 0, null, now())
    on conflict (member_name) do update set pin_hash = null, legacy_sha = null, must_change = true, fail_count = 0, total_fails = 0, lock_until = null, updated_at = now();
    delete from ignis_sessions where member_name = n and token <> p_token;
    cnt := cnt + 1;
  end loop;
  insert into ignis_sec_audit(member, tbl, action, detail) values (r.member_name, 'ignis_member_auth', 'reset_all_common', cnt || ' until ' || p_until);
  return jsonb_build_object('ok', true, 'count', cnt, 'until', p_until);
end $$;

-- 관리자 모드: 공용 비밀번호 기간 바로 끝내기
create or replace function public.ignis_end_common(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not r.is_admin then return jsonb_build_object('ok', false, 'error', 'admin_only'); end if;
  update ignis_common_pin set valid_until = now() where id = 1;
  insert into ignis_sec_audit(member, tbl, action, detail) values (r.member_name, 'ignis_common_pin', 'end', '');
  return jsonb_build_object('ok', true);
end $$;

-- 로그인: 등록된 회원만 / 본인 비번 없으면 기간 안 공용 비번만 / 임시·공용이면 first=true / 누적 실패 단계별 잠금
create or replace function public.ignis_login(p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a ignis_member_auth%rowtype; ok boolean := false; tok text; fails int; tot int; lockm int;
begin
  if coalesce(trim(p_name),'') = '' or coalesce(p_pin,'') !~ '^\d{4}$' then
    return jsonb_build_object('ok', false, 'error', 'format');
  end if;
  select * into a from ignis_member_auth where member_name = p_name for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'no_pin');
  end if;
  if a.lock_until is not null and a.lock_until > now() then
    return jsonb_build_object('ok', false, 'error', 'locked', 'wait', ceil(extract(epoch from a.lock_until - now())));
  end if;
  if a.pin_hash is null and a.legacy_sha is null then
    if not exists(select 1 from ignis_common_pin where id = 1 and pin_hash is not null and valid_until > now()) then
      return jsonb_build_object('ok', false, 'error', 'no_pin');
    end if;
    ok := ignis_common_ok(p_pin);
  elsif a.pin_hash is not null then
    ok := crypt(p_pin, a.pin_hash) = a.pin_hash;
  else
    ok := encode(digest(p_pin, 'sha256'), 'hex') = a.legacy_sha;
    if ok then update ignis_member_auth set pin_hash = crypt(p_pin, gen_salt('bf', 8)), legacy_sha = null where member_name = p_name; end if;
  end if;
  if not ok then
    update ignis_member_auth set fail_count = fail_count + 1, total_fails = total_fails + 1, updated_at = now()
     where member_name = p_name returning fail_count, total_fails into fails, tot;
    if fails >= 5 then
      lockm := case when tot >= 15 then 60 when tot >= 10 then 15 else 1 end;
      update ignis_member_auth set fail_count = 0, lock_until = now() + make_interval(mins => lockm) where member_name = p_name;
      insert into ignis_sec_audit(member, tbl, action, detail) values (p_name, 'ignis_member_auth', 'login_lock', lockm || 'min, total ' || tot);
      return jsonb_build_object('ok', false, 'error', 'locked', 'wait', lockm * 60);
    end if;
    return jsonb_build_object('ok', false, 'error', 'wrong', 'fails', fails);
  end if;
  update ignis_member_auth set fail_count = 0, total_fails = 0, lock_until = null, updated_at = now() where member_name = p_name;
  tok := encode(gen_random_bytes(24), 'hex');
  insert into ignis_sessions(token, member_name) values (tok, p_name);
  delete from ignis_sessions where expires_at < now();
  return jsonb_build_object('ok', true, 'token', tok, 'name', p_name, 'staff', ignis_is_staff(p_name), 'first', a.must_change);
end $$;

-- 비밀번호 변경: 공용·임시 번호로도 변경 가능, 쉬운 번호·같은 번호 금지, 변경하면 must_change 해제
create or replace function public.ignis_change_pin(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; a ignis_member_auth%rowtype; ok boolean;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  if coalesce(p_new,'') !~ '^\d{4}$' then return jsonb_build_object('ok', false, 'error', 'format'); end if;
  if p_new = '0001' or p_new ~ '^(\d)\1{3}$' or p_new in ('1234','4321','0123') then return jsonb_build_object('ok', false, 'error', 'weak'); end if;
  if p_new = p_old then return jsonb_build_object('ok', false, 'error', 'same'); end if;
  select * into a from ignis_member_auth where member_name = r.member_name for update;
  ok := found and ((a.pin_hash is not null and crypt(p_old, a.pin_hash) = a.pin_hash)
                 or (a.pin_hash is null and a.legacy_sha = encode(digest(p_old,'sha256'),'hex'))
                 or (a.pin_hash is null and a.legacy_sha is null and ignis_common_ok(p_old)));
  if not ok then return jsonb_build_object('ok', false, 'error', 'wrong'); end if;
  update ignis_member_auth set pin_hash = crypt(p_new, gen_salt('bf', 8)), legacy_sha = null, must_change = false, updated_at = now() where member_name = r.member_name;
  delete from ignis_sessions where member_name = r.member_name and token <> p_token;
  return jsonb_build_object('ok', true);
end $$;

-- 운영진 화면: 회원별 비밀번호 상태 + 공용 비번 마감 시각
create or replace function public.ignis_pin_status(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not (r.is_admin or r.is_staff) then return null; end if;
  return coalesce((select jsonb_object_agg(member_name, case when pin_hash is null and legacy_sha is null then 'common' when must_change then 'temp' else 'set' end)
                     from ignis_member_auth), '{}'::jsonb)
         || jsonb_build_object('__common_until', (select valid_until from ignis_common_pin where id = 1 and valid_until > now()));
end $$;

revoke all on function public.ignis_issue_temp_pin(text,text), public.ignis_pin_status(text),
  public.ignis_reset_all_common(text,text[],text,timestamptz), public.ignis_end_common(text) from public;
grant execute on function public.ignis_issue_temp_pin(text,text), public.ignis_pin_status(text),
  public.ignis_reset_all_common(text,text[],text,timestamptz), public.ignis_end_common(text),
  public.ignis_reset_pin(text,text), public.ignis_login(text,text), public.ignis_change_pin(text,text,text) to anon, authenticated;

create index if not exists ignis_sec_audit_member_action_at on public.ignis_sec_audit(member, action, at);

-- ===== AI관리자 댓글: 서버 함수로만 작성 + 서버 중복 차단 =====
alter table public.ignis_comments add column if not exists dedupe_key text;
alter table public.ignis_comments add column if not exists posted_by text;
create unique index if not exists ignis_comments_dedupe_uq on public.ignis_comments(dedupe_key) where dedupe_key is not null;

create or replace function public.ignis_ai_comment(p_event_id text, p_body text, p_key text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare me text := ignis_me(); k text; nid bigint; recent int;
begin
  if me is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  if coalesce(p_event_id,'') = '' or coalesce(p_body,'') = '' or length(p_body) > 600 then return jsonb_build_object('ok', false, 'error', 'format'); end if;
  select count(*) into recent from ignis_comments where posted_by = me and ts > (extract(epoch from now()) * 1000)::bigint - 60000;
  if recent >= 20 then
    insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_comments', 'ai_rate', p_event_id);
    return jsonb_build_object('ok', false, 'error', 'rate');
  end if;
  k := p_event_id || '|' || coalesce(nullif(p_key,''), md5(left(p_body, 45)) || '|' || floor(extract(epoch from now()) / 21600)::text);
  insert into ignis_comments(event_id, member_name, body, ts, dedupe_key, posted_by)
  values (p_event_id, '🤖 AI관리자', p_body, (extract(epoch from now()) * 1000)::bigint, k, me)
  on conflict (dedupe_key) where dedupe_key is not null do nothing
  returning id into nid;
  return jsonb_build_object('ok', true, 'id', nid, 'dup', nid is null);
end $$;
revoke all on function public.ignis_ai_comment(text,text,text) from public;
grant execute on function public.ignis_ai_comment(text,text,text) to anon, authenticated;

commit;

select 'sec2c 적용 완료' as 결과, (select count(*) from public.ignis_member_auth) as 등록회원;
