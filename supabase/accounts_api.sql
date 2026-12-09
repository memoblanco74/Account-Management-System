create or replace function public._acc_perms(p_text text)
returns jsonb language plpgsql immutable set search_path to 'public' as $$
begin
  return coalesce(nullif(p_text,'')::jsonb,'{}'::jsonb);
exception when others then
  return '{}'::jsonb;
end $$;

create or replace function public._acc_auth(payload jsonb, p_perm text default null)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  u record;
  p jsonb;
begin
  select username, comment, a_permissions_json into u from users
   where username = lower(trim(coalesce(payload->>'username','')))
     and password_encoded = payload->>'password'
     and not coalesce(disabled,false)
   limit 1;
  if not found then raise exception 'Invalid username or password.'; end if;
  p := _acc_perms(u.a_permissions_json);
  if p_perm is not null and coalesce(p->>p_perm,'false') <> 'true' then
    raise exception 'You do not have permission for this action.';
  end if;
  return jsonb_build_object(
    'username', u.username, 'name', coalesce(u.comment,''),
    'canAdd', coalesce(p->>'canAdd','false')='true',
    'canEdit', coalesce(p->>'canEdit','false')='true',
    'canDelete', coalesce(p->>'canDelete','false')='true',
    'canImport', coalesce(p->>'canImport','false')='true',
    'canManageUsers', coalesce(p->>'canManageUsers','false')='true');
end $$;

create or replace function public.acc_whoami(payload jsonb)
returns jsonb language sql security definer set search_path to 'public' as $$
  select _acc_auth(payload)
$$;

create or replace function public.acc_data(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload);
begin
  return jsonb_build_object(
    'me', me,
    'accounts', coalesce((select jsonb_agg(to_jsonb(a) || jsonb_build_object('auto_devices', s.devices) order by a.name) from accounts a left join acc_software_auto s on s.account_id=a.id),'[]'::jsonb),
    'logs', coalesce((select jsonb_agg(jsonb_build_object('timestamp',l.created_at,'user',l.username,'action',l.action,'details',l.details) order by l.created_at desc)
                      from (select * from accountlogs order by created_at desc limit 500) l),'[]'::jsonb),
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
end $$;

create or replace function public.acc_save_account(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  v_edit boolean := coalesce((payload->>'isEdit')::boolean,false);
  a accounts;
begin
  perform _acc_auth(payload, case when v_edit then 'canEdit' else 'canAdd' end);
  a := jsonb_populate_record(null::accounts, payload->'account');
  if coalesce(trim(a.name),'')='' or coalesce(trim(a.site),'')='' then raise exception 'Name and site are required.'; end if;
  if v_edit then
    update accounts set site=a.site, name=a.name, floor=a.floor, convention=a.convention, image=a.image, image_type=a.image_type,
      windows_activation=a.windows_activation, domain=a.domain, software_apps=a.software_apps, wfh_apps=a.wfh_apps,
      knowledge_links=a.knowledge_links, floor_plan_urls=a.floor_plan_urls
    where id=a.id;
    if not found then raise exception 'Account not found.'; end if;
    return jsonb_build_object('message','Updated successfully');
  end if;
  a.id := coalesce(nullif(a.id,''), 'acc-' || (extract(epoch from clock_timestamp())*1000)::bigint);
  insert into accounts select a.*;
  return jsonb_build_object('message','Added successfully');
end $$;

create or replace function public.acc_delete_accounts(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  n integer;
begin
  perform _acc_auth(payload,'canDelete');
  delete from accounts where id in (select jsonb_array_elements_text(payload->'ids'));
  get diagnostics n = row_count;
  return jsonb_build_object('message', n || ' accounts deleted.');
end $$;

create or replace function public.acc_log(payload jsonb)
returns void language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload);
begin
  insert into accountlogs(created_at, username, action, details)
  values (now(), me->>'username', left(payload->>'action',100), left(payload->>'details',1000));
end $$;

create or replace function public.acc_save_user(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload,'canManageUsers');
  d jsonb := payload->'user';
  v_user text := lower(trim(coalesce(d->>'username','')));
  v_pass text := nullif(d->>'password','');
  v_perms text;
begin
  if v_user='' then raise exception 'Username is required.'; end if;
  if v_user='maadminhe' and me->>'username'<>'maadminhe' then raise exception 'Only the main admin can edit this account.'; end if;
  if v_pass is not null and v_pass !~ '^[0-9a-f]{64}$' then raise exception 'Invalid password format.'; end if;
  v_perms := json_build_object(
    'canAdd',coalesce((d->>'canAdd')::boolean,false),'canEdit',coalesce((d->>'canEdit')::boolean,false),
    'canDelete',coalesce((d->>'canDelete')::boolean,false),'canImport',coalesce((d->>'canImport')::boolean,false),
    'canManageUsers',coalesce((d->>'canManageUsers')::boolean,false))::text;
  update users set a_permissions_json=v_perms, comment=coalesce(d->>'name',''), password_encoded=coalesce(v_pass,password_encoded) where username=v_user;
  if found then return jsonb_build_object('message','User updated'); end if;
  if v_pass is null then raise exception 'Password is required for a new user.'; end if;
  insert into users(username,password_encoded,a_permissions_json,comment) values (v_user,v_pass,v_perms,coalesce(d->>'name',''));
  return jsonb_build_object('message','User added');
end $$;

create or replace function public.acc_delete_user(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload,'canManageUsers');
  v_user text := lower(trim(coalesce(payload->>'target','')));
begin
  if v_user='maadminhe' then raise exception 'Cannot delete the main admin account.'; end if;
  if v_user=me->>'username' then raise exception 'Cannot delete yourself.'; end if;
  delete from users where username=v_user;
  if not found then raise exception 'User not found.'; end if;
  return jsonb_build_object('message','User deleted');
end $$;

revoke all on function public._acc_auth(jsonb,text) from public, anon, authenticated;
revoke all on function public._acc_perms(text) from public, anon, authenticated;
grant execute on function public.acc_whoami(jsonb), public.acc_data(jsonb), public.acc_save_account(jsonb), public.acc_delete_accounts(jsonb), public.acc_log(jsonb), public.acc_save_user(jsonb), public.acc_delete_user(jsonb) to anon, authenticated;
