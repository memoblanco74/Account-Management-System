create table if not exists public.acc_floor_plans (site text not null, floor text not null, url text not null, updated_by text, updated_at timestamptz not null default now(), primary key (site, floor));
create unique index if not exists acc_floor_plans_key on public.acc_floor_plans (lower(trim(site)), upper(trim(floor)));
alter table public.acc_floor_plans enable row level security;

insert into acc_floor_plans(site, floor, url, updated_by)
select distinct on (lower(site_t), floor_u) site_t, floor_u, url_t, 'seed'
from (
  select trim(a.site) site_t, upper(trim(f.f)) floor_u, trim(u.u) url_t,
         count(*) over (partition by lower(trim(a.site)), upper(trim(f.f)), trim(u.u)) c
  from accounts a
  cross join lateral regexp_split_to_table(trim(a.floor), '\s*\|\s*|\s+[lL]\s+') with ordinality f(f,o)
  join lateral regexp_split_to_table(trim(a.floor_plan_urls), '\s*,\s*') with ordinality u(u,o) on u.o = f.o
  where coalesce(a.floor,'') <> '' and coalesce(a.floor_plan_urls,'') <> ''
    and array_length(regexp_split_to_array(trim(a.floor), '\s*\|\s*|\s+[lL]\s+'),1) = array_length(regexp_split_to_array(trim(a.floor_plan_urls), '\s*,\s*'),1)
    and trim(f.f) <> '' and trim(u.u) <> ''
) x
order by lower(site_t), floor_u, c desc
on conflict do nothing;

create or replace function public._acc_plans_for(p_site text, p_floors text)
returns text language sql stable set search_path to 'public' as $$
  with t as (
    select trim(x.f) f, x.o from regexp_split_to_table(coalesce(p_floors,''), '\s*\|\s*|\s+[lL]\s+') with ordinality x(f,o) where trim(x.f) <> ''
  ), m as (
    select t.o, p.url from t left join acc_floor_plans p on lower(trim(p.site)) = lower(trim(p_site)) and upper(trim(p.floor)) = upper(t.f)
  )
  select case when count(*) > 0 and bool_and(url is not null)
    then (select string_agg(z.u, ', ' order by z.o) from (select url u, min(o) o from m group by url) z) end
  from m
$$;
revoke all on function public._acc_plans_for(text,text) from public, anon, authenticated;

create or replace function public.acc_floor_plans_save(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
  n integer;
begin
  create temp table _fp on commit drop as
    select distinct on (lower(trim(e->>'site')), upper(trim(e->>'floor')))
      trim(e->>'site') site, upper(trim(e->>'floor')) floor, trim(e->>'url') url
    from jsonb_array_elements(coalesce(payload->'items','[]'::jsonb)) e
    where coalesce(trim(e->>'site'),'') <> '' and coalesce(trim(e->>'floor'),'') <> '' and coalesce(trim(e->>'url'),'') <> '';
  delete from acc_floor_plans where true;
  insert into acc_floor_plans(site, floor, url, updated_by, updated_at) select site, floor, url, me->>'username', now() from _fp;
  get diagnostics n = row_count;
  insert into accountlogs(created_at, username, action, details) values (now(), me->>'username', 'Floor Plans Saved', n || ' plans');
  return jsonb_build_object('message', 'Saved', 'count', n);
end $$;
revoke all on function public.acc_floor_plans_save(jsonb) from public;
grant execute on function public.acc_floor_plans_save(jsonb) to anon, authenticated;

do $d$
declare f text;
begin
  f := pg_get_functiondef('public.acc_review_data(jsonb)'::regprocedure);
  if position('''plans'', coalesce' in f) = 0 then
    f := replace(f, '''new'', coalesce((', E'''plans'', coalesce((select jsonb_agg(jsonb_build_object(''site'', p.site, ''floor'', p.floor, ''url'', p.url) order by lower(p.site), p.floor) from acc_floor_plans p), ''[]''::jsonb),\n    ''new'', coalesce((');
    execute f;
  end if;
  f := pg_get_functiondef('public.acc_review_apply(jsonb)'::regprocedure);
  if position('_acc_plans_for' in f) = 0 then
    f := replace(f, E'  select * into r from accounts where id = payload->>''id'';', E'  update accounts set floor_plan_urls = coalesce(_acc_plans_for(site, floor), floor_plan_urls) where id = payload->>''id'';\n  select * into r from accounts where id = payload->>''id'';');
    f := replace(f, E'    nw.archived_at := null;', E'    nw.floor_plan_urls := coalesce(_acc_plans_for(nw.site, nw.floor), '''');\n    nw.archived_at := null;');
    execute f;
  end if;
  f := pg_get_functiondef('public.acc_review_new_create(jsonb)'::regprocedure);
  if position('_acc_plans_for' in f) = 0 then
    f := replace(f, E'  delete from acc_review_new where conv = v_conv;', E'  update accounts set floor_plan_urls = coalesce(_acc_plans_for(site, floor), '''') where convention = v_conv and name = v_name;\n  delete from acc_review_new where conv = v_conv;');
    execute f;
  end if;
end $d$;
