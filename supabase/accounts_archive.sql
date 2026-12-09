alter table public.accounts add column if not exists archived_at timestamptz, add column if not exists archived_by text;

create or replace function public.acc_set_archived(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload,'canEdit');
  v_on boolean := (payload->>'archived')::boolean;
begin
  if v_on is null then raise exception 'Missing archive state.'; end if;
  update accounts set archived_at = case when v_on then now() end, archived_by = case when v_on then me->>'username' end where id = payload->>'id';
  if not found then raise exception 'Account not found.'; end if;
  return jsonb_build_object('message', case when v_on then 'Account archived' else 'Account restored' end);
end $$;

grant execute on function public.acc_set_archived(jsonb) to anon, authenticated;
