-- 이그니스 보안 ①단계: 회원 PIN·관리자 비밀번호 비공개 테이블 + 서버 로그인 함수
-- 기존 데이터는 건드리지 않음(추가만). 여러 번 실행해도 안전.
-- 사용법: Supabase 대시보드 > SQL Editor > New query > 아래 전체 붙여넣고 Run

create table if not exists public.ignis_member_auth (
  member_name text primary key,
  pin_hash text,
  legacy_sha text,
  fail_count int not null default 0,
  lock_until timestamptz,
  updated_at timestamptz not null default now()
);
alter table public.ignis_member_auth enable row level security;

create table if not exists public.ignis_sessions (
  token text primary key,
  member_name text not null,
  is_admin boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '180 days',
  last_seen timestamptz not null default now()
);
create index if not exists ignis_sessions_member_idx on public.ignis_sessions(member_name);
alter table public.ignis_sessions enable row level security;

create table if not exists public.ignis_admin_secret (
  id int primary key default 1 check (id = 1),
  pw_hash text,
  legacy_sha text,
  fail_count int not null default 0,
  lock_until timestamptz
);
alter table public.ignis_admin_secret enable row level security;
insert into public.ignis_admin_secret(id, legacy_sha)
values (1, '<관리자 비밀번호 해시 — 점검본에서 삭제>')
on conflict (id) do nothing;

insert into public.ignis_member_auth(member_name, pin_hash, legacy_sha)
select k,
  case when (v #>> '{}') ~ '^[a-f0-9]{64}$' then null else extensions.crypt(v #>> '{}', extensions.gen_salt('bf', 8)) end,
  case when (v #>> '{}') ~ '^[a-f0-9]{64}$' then v #>> '{}' else null end
from public.ignis_state s, jsonb_each(s.value->'memberPins') e(k, v)
where s.key = 'events' and jsonb_typeof(v) = 'string' and coalesce(v #>> '{}', '') <> ''
on conflict (member_name) do nothing;

create or replace function public.ignis_is_staff(p_name text) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(
    (select (s.value->'staffOverrides'->p_name->>'on')::boolean from ignis_state s where s.key='events' and s.value->'staffOverrides' ? p_name),
    p_name = any(array['서힘찬','최윤하','최용호','임유나','전은지'])
  );
$$;

create or replace function public.ignis_session_member(p_token text) returns table(member_name text, is_admin boolean, is_staff boolean)
language plpgsql security definer set search_path = public as $$
begin
  return query
  update ignis_sessions s set last_seen = now()
   where s.token = p_token and s.expires_at > now()
  returning s.member_name, s.is_admin, ignis_is_staff(s.member_name);
end $$;

create or replace function public.ignis_login(p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a ignis_member_auth%rowtype; ok boolean := false; tok text; first boolean := false; fails int;
begin
  if coalesce(trim(p_name),'') = '' or coalesce(p_pin,'') !~ '^\d{4}$' then
    return jsonb_build_object('ok', false, 'error', 'format');
  end if;
  select * into a from ignis_member_auth where member_name = p_name for update;
  if found and a.lock_until is not null and a.lock_until > now() then
    return jsonb_build_object('ok', false, 'error', 'locked', 'wait', ceil(extract(epoch from a.lock_until - now())));
  end if;
  if not found or (a.pin_hash is null and a.legacy_sha is null) then
    if p_pin <> '0001' then return jsonb_build_object('ok', false, 'error', 'initial'); end if;
    insert into ignis_member_auth(member_name, pin_hash) values (p_name, crypt(p_pin, gen_salt('bf', 8)))
    on conflict (member_name) do update set pin_hash = excluded.pin_hash, legacy_sha = null, fail_count = 0, lock_until = null, updated_at = now();
    ok := true; first := true;
  elsif a.pin_hash is not null then
    ok := crypt(p_pin, a.pin_hash) = a.pin_hash;
  else
    ok := encode(digest(p_pin, 'sha256'), 'hex') = a.legacy_sha;
    if ok then update ignis_member_auth set pin_hash = crypt(p_pin, gen_salt('bf', 8)), legacy_sha = null where member_name = p_name; end if;
  end if;
  if not ok then
    update ignis_member_auth set fail_count = fail_count + 1, updated_at = now() where member_name = p_name returning fail_count into fails;
    if coalesce(fails,0) >= 5 then
      update ignis_member_auth set fail_count = 0, lock_until = now() + interval '1 minute' where member_name = p_name;
      return jsonb_build_object('ok', false, 'error', 'locked', 'wait', 60);
    end if;
    return jsonb_build_object('ok', false, 'error', 'wrong', 'fails', coalesce(fails,0));
  end if;
  update ignis_member_auth set fail_count = 0, lock_until = null, updated_at = now() where member_name = p_name;
  tok := encode(gen_random_bytes(24), 'hex');
  insert into ignis_sessions(token, member_name) values (tok, p_name);
  delete from ignis_sessions where expires_at < now();
  return jsonb_build_object('ok', true, 'token', tok, 'name', p_name, 'staff', ignis_is_staff(p_name), 'first', first);
end $$;

create or replace function public.ignis_whoami(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'name', r.member_name, 'staff', r.is_staff, 'admin', r.is_admin);
end $$;

create or replace function public.ignis_logout(p_token text) returns void
language sql security definer set search_path = public as $$ delete from ignis_sessions where token = p_token; $$;

create or replace function public.ignis_change_pin(p_token text, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; a ignis_member_auth%rowtype; ok boolean;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  if coalesce(p_new,'') !~ '^\d{4}$' then return jsonb_build_object('ok', false, 'error', 'format'); end if;
  select * into a from ignis_member_auth where member_name = r.member_name for update;
  ok := found and ((a.pin_hash is not null and crypt(p_old, a.pin_hash) = a.pin_hash) or (a.pin_hash is null and a.legacy_sha = encode(digest(p_old,'sha256'),'hex')));
  if not ok then return jsonb_build_object('ok', false, 'error', 'wrong'); end if;
  update ignis_member_auth set pin_hash = crypt(p_new, gen_salt('bf', 8)), legacy_sha = null, updated_at = now() where member_name = r.member_name;
  delete from ignis_sessions where member_name = r.member_name and token <> p_token;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.ignis_admin_login(p_token text, p_pw text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r record; s ignis_admin_secret%rowtype; ok boolean; fails int;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  select * into s from ignis_admin_secret where id = 1 for update;
  if s.lock_until is not null and s.lock_until > now() then return jsonb_build_object('ok', false, 'error', 'locked'); end if;
  ok := (s.pw_hash is not null and crypt(p_pw, s.pw_hash) = s.pw_hash) or (s.pw_hash is null and s.legacy_sha = encode(digest(p_pw,'sha256'),'hex'));
  if not ok then
    update ignis_admin_secret set fail_count = fail_count + 1 where id = 1 returning fail_count into fails;
    if fails >= 5 then update ignis_admin_secret set fail_count = 0, lock_until = now() + interval '5 minutes' where id = 1; end if;
    return jsonb_build_object('ok', false, 'error', 'wrong');
  end if;
  if s.pw_hash is null then
    update ignis_admin_secret set pw_hash = crypt(p_pw, gen_salt('bf', 8)), legacy_sha = null where id = 1;
  end if;
  update ignis_admin_secret set fail_count = 0, lock_until = null where id = 1;
  update ignis_sessions set is_admin = true where token = p_token;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.ignis_check_admin_pw(p_token text, p_pw text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare r record; s ignis_admin_secret%rowtype;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null then return false; end if;
  select * into s from ignis_admin_secret where id = 1;
  return (s.pw_hash is not null and crypt(p_pw, s.pw_hash) = s.pw_hash) or (s.pw_hash is null and s.legacy_sha = encode(digest(p_pw,'sha256'),'hex'));
end $$;

create or replace function public.ignis_reset_pin(p_token text, p_target text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not (r.is_admin or r.is_staff) then return jsonb_build_object('ok', false, 'error', 'forbidden'); end if;
  delete from ignis_member_auth where member_name = p_target;
  delete from ignis_sessions where member_name = p_target;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.ignis_pin_set_names(p_token text) returns text[]
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from ignis_session_member(p_token);
  if r.member_name is null or not (r.is_admin or r.is_staff) then return null; end if;
  return array(select member_name from ignis_member_auth where pin_hash is not null or legacy_sha is not null);
end $$;

revoke all on function public.ignis_is_staff(text), public.ignis_session_member(text) from public, anon, authenticated;
revoke all on function public.ignis_login(text,text), public.ignis_whoami(text), public.ignis_logout(text), public.ignis_change_pin(text,text,text),
  public.ignis_admin_login(text,text), public.ignis_check_admin_pw(text,text), public.ignis_reset_pin(text,text), public.ignis_pin_set_names(text) from public;
grant execute on function public.ignis_login(text,text), public.ignis_whoami(text), public.ignis_logout(text), public.ignis_change_pin(text,text,text),
  public.ignis_admin_login(text,text), public.ignis_check_admin_pw(text,text), public.ignis_reset_pin(text,text), public.ignis_pin_set_names(text) to anon, authenticated;

-- 확인: 아래 결과에 회원 수(약 68)가 나오면 성공
select count(*) as 복사된_PIN수 from public.ignis_member_auth;
