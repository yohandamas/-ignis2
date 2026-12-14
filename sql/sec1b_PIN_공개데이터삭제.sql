-- 이그니스 보안 ①단계 마무리: v229를 닷홈에 올린 "뒤"에 실행
-- 공개 데이터(ignis_state)에서 회원 PIN을 지우고, 예전 화면이 다시 써 넣어도 자동으로 지워지게 함
create or replace function public.ignis_state_strip_pins_fn() returns trigger
language plpgsql set search_path = public as $$
begin
  if new.value ? 'memberPins' then new.value := new.value - 'memberPins'; end if;
  return new;
end $$;
drop trigger if exists ignis_state_strip_pins_trg on public.ignis_state;
create trigger ignis_state_strip_pins_trg before insert or update on public.ignis_state
for each row execute function public.ignis_state_strip_pins_fn();
update public.ignis_state set value = value - 'memberPins' where key = 'events' and value ? 'memberPins';
-- 백업에 남은 PIN도 제거
update public.ignis_state_backup set value = value - 'memberPins' where value ? 'memberPins';
select (value ? 'memberPins') as 아직_남아있음 from public.ignis_state where key='events';
