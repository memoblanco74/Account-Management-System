alter table public.acc_software_auto add column if not exists site_devices integer not null default 0, add column if not exists wfh_devices integer not null default 0;
insert into public.security_flags(key, value) values ('acc_public_view', true)
on conflict (key) do update set value = excluded.value;

create or replace function public.acc_data(payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path to 'public'
as $function$
declare
  me jsonb;
  guest boolean := false;
begin
  if coalesce(trim(payload->>'username'), '') = '' then
    if not coalesce((select value from security_flags where key = 'acc_public_view'), false) then raise exception 'Login required.'; end if;
    guest := true;
  else
    me := _acc_auth(payload);
  end if;
  return jsonb_build_object(
    'me', me,
    'accounts', coalesce((select jsonb_agg(to_jsonb(a) || jsonb_build_object('auto_devices', s.devices, 'site_devices', s.site_devices, 'wfh_devices', s.wfh_devices) order by a.name) from accounts a left join acc_software_auto s on s.account_id=a.id),'[]'::jsonb),
    'logs', coalesce((select jsonb_agg(jsonb_build_object('timestamp',l.created_at,'user',l.username,'action',l.action,'details',l.details) order by l.created_at desc)
                      from (select * from accountlogs where not guest order by created_at desc limit 500) l),'[]'::jsonb),
    'users', case when (me->>'canManageUsers')::boolean then
      coalesce((select jsonb_agg(jsonb_build_object(
        'username',u.username,'name',coalesce(u.comment,''),
        'canAdd',coalesce(_acc_perms(u.a_permissions_json)->>'canAdd','false')='true',
        'canEdit',coalesce(_acc_perms(u.a_permissions_json)->>'canEdit','false')='true',
        'canDelete',coalesce(_acc_perms(u.a_permissions_json)->>'canDelete','false')='true',
        'canImport',coalesce(_acc_perms(u.a_permissions_json)->>'canImport','false')='true',
        'canManageUsers',coalesce(_acc_perms(u.a_permissions_json)->>'canManageUsers','false')='true') order by u.username)
        from users u where coalesce(trim(u.username),'')<>''),'[]'::jsonb)
      else '[]'::jsonb end);
end $function$;
