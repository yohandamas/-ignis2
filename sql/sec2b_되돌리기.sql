-- 12/14 잠금(sec2b) 후 문제가 생기면 실행: 예전처럼 누구나 읽기·쓰기로 즉시 복귀(PIN·세션 테이블은 그대로)
begin;
drop trigger if exists ignis_votes_guard_trg on public.ignis_votes;
drop trigger if exists ignis_state_guard_trg on public.ignis_state;
drop trigger if exists ignis_notif_guard_trg on public.ignis_notifications;
do $$ declare r record; begin
  for r in select schemaname, tablename, policyname from pg_policies
           where schemaname='public' and tablename in ('ignis_state','ignis_votes','ignis_comments','ignis_notifications','ignis_penalties','ignis_warnings','ignis_ball_checkouts','ignis_visits','ignis_presence','ignis_attend_cancels','ignis_match_sessions')
  loop execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename); end loop;
  for r in select unnest(array['ignis_state','ignis_votes','ignis_comments','ignis_notifications','ignis_penalties','ignis_warnings','ignis_ball_checkouts','ignis_visits','ignis_presence','ignis_attend_cancels','ignis_match_sessions']) t
  loop execute format('create policy open_all on public.%I for all to public using (true) with check (true)', r.t); end loop;
end $$;
commit;
