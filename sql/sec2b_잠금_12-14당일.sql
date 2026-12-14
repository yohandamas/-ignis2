-- 이그니스 보안 ②③단계 잠금 — 12/14 v230 이상 배포 "후"에 실행
-- 실행하면: 로그인 세션 없이 DB를 읽거나 쓸 수 없음. 운영진 설정은 운영진만, 남의 참석은 정해진 자동 전환만.
-- 되돌리기: sql/sec2b_되돌리기.sql

begin;

-- ===== 0) 기존 "누구나" 정책 전부 삭제 =====
do $$ declare r record; begin
  for r in select schemaname, tablename, policyname from pg_policies
           where schemaname='public' and tablename in ('ignis_state','ignis_votes','ignis_comments','ignis_notifications','ignis_penalties','ignis_warnings','ignis_ball_checkouts','ignis_visits','ignis_presence','ignis_attend_cancels','ignis_match_sessions')
  loop execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename); end loop;
end $$;

-- ===== 1) 공통: 로그인한 회원만 읽기 =====
create policy st_read on public.ignis_state for select to anon, authenticated using (ignis_me() is not null);
create policy st_update on public.ignis_state for update to anon, authenticated using (ignis_me() is not null) with check (ignis_me() is not null);

create policy v_read on public.ignis_votes for select to anon, authenticated using (ignis_me() is not null);
create policy v_ins on public.ignis_votes for insert to anon, authenticated with check (ignis_me() is not null);
create policy v_upd on public.ignis_votes for update to anon, authenticated using (ignis_me() is not null) with check (ignis_me() is not null);
create policy v_del on public.ignis_votes for delete to anon, authenticated using (ignis_me_staff() or member_name = ignis_me() or invited_by = ignis_me());

create policy c_read on public.ignis_comments for select to anon, authenticated using (ignis_me() is not null);
-- v231(GPT 점검 반영): 회원은 자기 이름으로만 댓글. AI관리자 댓글은 서버 함수 ignis_ai_comment 로만 작성, 삭제는 운영진만
create policy c_ins on public.ignis_comments for insert to anon, authenticated with check (member_name = ignis_me() or (ignis_me_staff() and member_name = '🤖 AI관리자'));
create policy c_del on public.ignis_comments for delete to anon, authenticated using (ignis_me_staff() or member_name = ignis_me());

create policy n_read on public.ignis_notifications for select to anon, authenticated using (ignis_me() is not null);
create policy n_ins on public.ignis_notifications for insert to anon, authenticated with check (ignis_me() is not null);
create policy n_upd on public.ignis_notifications for update to anon, authenticated using (ignis_me() is not null) with check (ignis_me() is not null);  -- 회원은 읽음표시(read_by에 본인 추가)만: 아래 트리거
create policy n_del on public.ignis_notifications for delete to anon, authenticated using (ignis_me_staff());

-- 페널티·경고: 본인 것 + 운영진 전체 / 쓰기는 운영진(당일취소 자동 경고는 본인 기록 허용)
create policy p_read on public.ignis_penalties for select to anon, authenticated using (ignis_me_staff() or member_name = ignis_me());
create policy p_write on public.ignis_penalties for all to anon, authenticated using (ignis_me_staff()) with check (ignis_me_staff());
create policy w_read on public.ignis_warnings for select to anon, authenticated using (ignis_me_staff() or member_name = ignis_me());
create policy w_ins on public.ignis_warnings for insert to anon, authenticated with check (ignis_me_staff() or (member_name = ignis_me() and category = '당일취소' and actor = '자동기록'));
create policy w_del on public.ignis_warnings for delete to anon, authenticated using (ignis_me_staff());

-- v231(GPT 점검 반영): 공불출·접속·출석취소·대진은 "읽기는 로그인 회원, 쓰기는 본인 것 또는 운영진"
create policy b_read on public.ignis_ball_checkouts for select to anon, authenticated using (ignis_me() is not null);
create policy b_ins on public.ignis_ball_checkouts for insert to anon, authenticated with check (ignis_me_staff() or member_name = ignis_me());
create policy b_upd on public.ignis_ball_checkouts for update to anon, authenticated using (ignis_me_staff() or member_name = ignis_me()) with check (ignis_me_staff() or member_name = ignis_me());
create policy b_del on public.ignis_ball_checkouts for delete to anon, authenticated using (ignis_me_staff() or (member_name = ignis_me() and not coalesce(settled,false)));
create policy vi_read on public.ignis_visits for select to anon, authenticated using (ignis_me() is not null);
create policy vi_ins on public.ignis_visits for insert to anon, authenticated with check (member_name = ignis_me());
create policy vi_del on public.ignis_visits for delete to anon, authenticated using (ignis_me_staff());
create policy pr_read on public.ignis_presence for select to anon, authenticated using (ignis_me() is not null);
create policy pr_ins on public.ignis_presence for insert to anon, authenticated with check (member_name = ignis_me());
create policy pr_upd on public.ignis_presence for update to anon, authenticated using (member_name = ignis_me()) with check (member_name = ignis_me());
create policy pr_del on public.ignis_presence for delete to anon, authenticated using (ignis_me_staff());
create policy ac_read on public.ignis_attend_cancels for select to anon, authenticated using (ignis_me() is not null);
create policy ac_ins on public.ignis_attend_cancels for insert to anon, authenticated with check (ignis_me_staff() or member_name = ignis_me());
create policy ac_del on public.ignis_attend_cancels for delete to anon, authenticated using (ignis_me_staff());
create policy ms_read on public.ignis_match_sessions for select to anon, authenticated using (ignis_me() is not null);
create policy ms_ins on public.ignis_match_sessions for insert to anon, authenticated with check (ignis_me_staff() or created_by = ignis_me());
create policy ms_upd on public.ignis_match_sessions for update to anon, authenticated using (ignis_me_staff() or created_by = ignis_me()) with check (ignis_me_staff() or created_by = ignis_me());
create policy ms_del on public.ignis_match_sessions for delete to anon, authenticated using (ignis_me_staff() or created_by = ignis_me());

-- 알림: 회원은 내용·시간·전체읽음은 못 바꾸고, read_by에 "본인 이름 추가"만
create or replace function public.ignis_notif_guard_fn() returns trigger
language plpgsql security definer set search_path = public as $$
declare me text := ignis_me();
begin
  if ignis_me_staff() then return new; end if;
  if (new.ts, new.body, new.read, new.meta) is distinct from (old.ts, old.body, old.read, old.meta)
     or not (new.read_by is not distinct from old.read_by or new.read_by = coalesce(old.read_by,'[]'::jsonb) || to_jsonb(me)) then
    insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_notifications', 'update', old.id::text);
    raise exception 'forbidden_notification_write';
  end if;
  return new;
end $$;
drop trigger if exists ignis_notif_guard_trg on public.ignis_notifications;
create trigger ignis_notif_guard_trg before update on public.ignis_notifications for each row execute function public.ignis_notif_guard_fn();

-- ===== 2) 참석(votes): 남의 참석은 정해진 자동 전환만 =====
create or replace function public.ignis_votes_guard_fn() returns trigger
language plpgsql security definer set search_path = public as $$
declare me text := ignis_me(); staff boolean := ignis_me_staff(); n record; o record;
begin
  if staff then return coalesce(new, old); end if;
  if tg_op = 'DELETE' then return old; end if;           -- 삭제는 정책(v_del)에서 이미 제한
  n := new;
  if n.member_name = me then return new; end if;          -- 본인 행
  if coalesce(n.invited_by, '') = me and (coalesce(n.is_invite,false) or n.vote_type = 'guest_pending' or n.district = '관외') then return new; end if; -- 내가 초대한 게스트·초청
  if tg_op = 'UPDATE' then
    o := old;
    -- 자동 처리로 허용하는 전환: 대기→참석(승급), 참석→대기(정원 축소로 되돌림), 대기→불참(시작 전 자동 정리), 참석 유지 중 표시 정리
    if (o.status = 'waiting' and n.status = 'attend')
       or (o.status = 'attend' and n.status = 'waiting' and n.vote_type in ('regular','consecutive','pong','gender_wait'))
       or (o.status = 'waiting' and n.status = 'absent')
       or (o.status = n.status and o.member_name = n.member_name and o.gender is not distinct from n.gender) then
      -- v231(GPT 점검 반영): 남의 상태를 바꾸는 자동 전환은 모두 기록 + 1분에 12건 넘으면 차단(악용 방지).
      if o.status is distinct from n.status then
        if (select count(*) from ignis_sec_audit where member = me and action = 'auto_move' and at > now() - interval '1 minute') >= 12 then
          insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_votes', 'auto_move_rate', coalesce(n.event_id,'') || ' ' || n.member_name);
          raise exception 'forbidden_vote_rate';
        end if;
        insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_votes', 'auto_move', coalesce(n.event_id,'') || ' ' || n.member_name || ' ' || o.status || '>' || n.status);
      end if;
      return new;
    end if;
  end if;
  insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_votes', tg_op, coalesce(n.event_id,'') || ' ' || coalesce(n.member_name,'') || ' ' || coalesce(n.status,''));
  raise exception 'forbidden_vote_write';
end $$;
drop trigger if exists ignis_votes_guard_trg on public.ignis_votes;
create trigger ignis_votes_guard_trg before insert or update on public.ignis_votes for each row execute function public.ignis_votes_guard_fn();

-- ===== 3) 공유 데이터(ignis_state): 운영진 설정은 운영진만 — 막힌 항목은 원래 값으로 되돌리고 기록 =====
create or replace function public.ignis_state_guard_fn() returns trigger
language plpgsql security definer set search_path = public as $$
declare me text := ignis_me(); k text; staff_only text[] := array[
  'siteSettings','staffOverrides','vip3Members','districtOverrides','removedMembers','memberInfo','eventOverrides','skippedDates',
  'tournamentMarks','wholeCancelled','preClosed','genderClosed','inviteClosed','inviteCourts','dayCapacity','socialEvents','approvedAt',
  'genderFlexApproved','ballRefillHistory','ballStockLastRefill','removedTemplateIds','capacityOverrides','extraMembers','pendingApproval','vip3WelcomePending'];
  t jsonb; ot jsonb; merged jsonb;
begin
  new.value := new.value - 'feeStatus' - 'memberPins';
  if ignis_me_staff() or me is null then return new; end if; -- me is null = 서버 함수(가입신청 등) 내부 처리
  foreach k in array staff_only loop
    if (new.value -> k) is distinct from (old.value -> k) then
      insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_state', 'revert', k);
      if old.value ? k then new.value := jsonb_set(new.value, array[k], old.value -> k); else new.value := new.value - k; end if;
    end if;
  end loop;
  -- 일정(templates): 회원은 "유니온 1회성 일정 추가"만 가능, 기존 일정 수정·삭제는 되돌림
  merged := coalesce(old.value->'templates', '[]'::jsonb);
  for t in select * from jsonb_array_elements(coalesce(new.value->'templates','[]'::jsonb)) loop
    select x into ot from jsonb_array_elements(coalesce(old.value->'templates','[]'::jsonb)) x where x->>'id' = t->>'id';
    if ot is null then
      if t->>'location' = '유니온' and coalesce((t->>'quick')::boolean, false) and t ? 'specificDate' then merged := merged || jsonb_build_array(t);
      else insert into ignis_sec_audit(member, tbl, action, detail) values (me, 'ignis_state', 'revert', 'templates+' || coalesce(t->>'id','')); end if;
    end if;
  end loop;
  if merged::text <> coalesce(new.value->'templates','[]'::jsonb)::text then
    new.value := jsonb_set(new.value, '{templates}', merged);
  end if;
  return new;
end $$;
drop trigger if exists ignis_state_guard_trg on public.ignis_state;
create trigger ignis_state_guard_trg before update on public.ignis_state for each row execute function public.ignis_state_guard_fn();

-- 공개 데이터에서 PIN·회비 제거
update public.ignis_state set value = value - 'memberPins' - 'feeStatus' where key = 'events';
update public.ignis_state_backup set value = value - 'memberPins' - 'feeStatus' where value ? 'memberPins' or value ? 'feeStatus';

commit;

-- 확인
select tablename, count(*) as 정책수 from pg_policies where schemaname='public' group by 1 order by 1;
