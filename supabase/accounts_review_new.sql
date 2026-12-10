create table if not exists public.acc_review_new (conv text primary key, proposal jsonb not null, sig text not null, devices integer not null default 0, computed_at timestamptz not null default now());
create table if not exists public.acc_review_new_state (conv text primary key, status text not null check (status in ('ignored')), by_user text, at timestamptz not null default now());
alter table public.acc_review_new enable row level security;
alter table public.acc_review_new_state enable row level security;

do $d$
declare f text;
begin
  f := pg_get_functiondef('public.acc_refresh_review()'::regprocedure);
  if position('new:' in f) = 0 then
    f := replace(f, E'where trim(code) <> '''' group by a.id\n  ),', E'where trim(code) <> '''' group by a.id\n    union all\n    select ''new:'' || n.conv, array[n.conv]\n    from (select cm.conv from comp cm group by cm.conv having count(*) >= 3) n\n    where n.conv not in (select upper(trim(x)) from accounts a2 cross join lateral regexp_split_to_table(coalesce(a2.convention,''''),''\\|'') x where trim(x) <> '''')\n  ),');
    f := replace(f, E'from _rv\n    on conflict (account_id) do update', E'from _rv where account_id not like ''new:%''\n    on conflict (account_id) do update');
    f := replace(f, 'from _rv where devices >= 3;', 'from _rv where devices >= 3 and account_id not like ''new:%'';');
    f := replace(f, E'  insert into acc_software_meta(id, sig)', E'  delete from acc_review_new where true;\n  insert into acc_review_new(conv, proposal, sig, devices, computed_at)\n    select substr(account_id, 5), proposal, sig, devices, now() from _rv where account_id like ''new:%'';\n  insert into acc_software_meta(id, sig)');
    execute f;
  end if;
end $d$;

do $d$
declare f text;
begin
  f := pg_get_functiondef('public.acc_review_data(jsonb)'::regprocedure);
  if position('''new'', coalesce' in f) = 0 then
    f := replace(f, '''rows'', coalesce((', E'''new'', coalesce((\n      select jsonb_agg(jsonb_build_object(''conv'', n.conv, ''devices'', n.devices, ''status'', st.status,\n        ''proposal'', jsonb_build_object(''wfh'', n.proposal->''wfh'',\n          ''sites'', coalesce((select jsonb_agg(e || jsonb_build_object(''site'', nullif(s.site,'''')) order by o)\n                             from jsonb_array_elements(n.proposal->''sites'') with ordinality t(e,o)\n                             left join acc_site_codes s on s.code = t.e->>''code''), ''[]''::jsonb))) order by n.devices desc, n.conv)\n      from acc_review_new n left join acc_review_new_state st on st.conv = n.conv), ''[]''::jsonb),\n    ''rows'', coalesce((');
    execute f;
  end if;
end $d$;

create or replace function public.acc_review_new_create(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canAdd');
  v_conv text := upper(trim(coalesce(payload->>'conv','')));
  v_name text := trim(coalesce(payload->>'name',''));
  v_site text := trim(coalesce(payload->>'site',''));
  e jsonb;
  i integer := 0;
  made integer := 0;
  v_id text;
begin
  if v_conv = '' then raise exception 'Convention is required.'; end if;
  if v_name = '' or v_site = '' then raise exception 'Name and site are required.'; end if;
  if exists (select 1 from accounts a cross join lateral regexp_split_to_table(coalesce(a.convention,''),'\|') x where upper(trim(x)) = v_conv) then
    raise exception 'This convention already has an account.';
  end if;
  v_id := 'acc-' || (extract(epoch from clock_timestamp())*1000)::bigint || '-0';
  insert into accounts(id, site, name, floor, convention, software_apps, wfh_apps)
    values (v_id, v_site, v_name, coalesce(payload->>'floor',''), v_conv, coalesce(payload->>'software_apps',''), coalesce(payload->>'wfh_apps',''));
  made := 1;
  for e in select * from jsonb_array_elements(coalesce(payload->'extras','[]'::jsonb)) loop
    i := i + 1;
    if coalesce(trim(e->>'site'),'') = '' then continue; end if;
    if exists (select 1 from accounts where lower(trim(name)) = lower(v_name) and lower(trim(site)) = lower(trim(e->>'site'))) then continue; end if;
    insert into accounts(id, site, name, floor, convention, software_apps, wfh_apps)
      values ('acc-' || (extract(epoch from clock_timestamp())*1000)::bigint || '-' || i, trim(e->>'site'), v_name, coalesce(e->>'floor',''), v_conv, coalesce(e->>'software_apps',''), coalesce(payload->>'wfh_apps',''));
    made := made + 1;
  end loop;
  delete from acc_review_new where conv = v_conv;
  delete from acc_review_new_state where conv = v_conv;
  insert into accountlogs(created_at, username, action, details)
    values (now(), me->>'username', 'Review Created', left(v_name || ' (' || v_site || ') ' || v_conv || case when made>1 then ' +' || (made-1) || ' cards' else '' end, 1000));
  return jsonb_build_object('message', 'Created', 'created', made);
end $$;

create or replace function public.acc_review_new_set_status(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
  v_status text := payload->>'status';
  v_conv text := upper(trim(coalesce(payload->>'conv','')));
begin
  if v_status = 'pending' then
    delete from acc_review_new_state where conv = v_conv;
  elsif v_status = 'ignored' then
    insert into acc_review_new_state(conv, status, by_user, at) values (v_conv, 'ignored', me->>'username', now())
      on conflict (conv) do update set status='ignored', by_user=excluded.by_user, at=now();
  else
    raise exception 'Invalid status.';
  end if;
  return jsonb_build_object('message','ok');
end $$;

revoke all on function public.acc_review_new_create(jsonb) from public;
revoke all on function public.acc_review_new_set_status(jsonb) from public;
grant execute on function public.acc_review_new_create(jsonb) to anon, authenticated;
grant execute on function public.acc_review_new_set_status(jsonb) to anon, authenticated;
