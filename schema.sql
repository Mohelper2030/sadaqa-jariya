-- ============================================================
-- فريق صدقة جارية — قاعدة البيانات وواجهة البيانات
-- Supabase / PostgreSQL
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- الجداول ----------

create table if not exists public.managers (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  name text,
  pass_hash text not null,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.sessions (
  token text primary key,
  manager_id uuid not null references public.managers(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '60 days')
);

create table if not exists public.months (
  id uuid primary key default gen_random_uuid(),
  ym text not null unique,
  opening_balance numeric(14,2) not null default 0,
  is_closed boolean not null default false,
  note text,
  created_at timestamptz not null default now()
);

create table if not exists public.categories (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  sort_order int not null default 100,
  created_at timestamptz not null default now()
);

create table if not exists public.donations (
  id uuid primary key default gen_random_uuid(),
  month_id uuid not null references public.months(id) on delete cascade,
  kind text not null check (kind in ('cash','inkind')),
  amount numeric(14,2),
  item_name text,
  quantity text,
  est_value numeric(14,2),
  details text,
  created_at timestamptz not null default now()
);

create table if not exists public.expenses (
  id uuid primary key default gen_random_uuid(),
  month_id uuid not null references public.months(id) on delete cascade,
  category_id uuid not null references public.categories(id),
  amount numeric(14,2) not null check (amount > 0),
  description text,
  created_at timestamptz not null default now()
);

create table if not exists public.cases (
  id uuid primary key default gen_random_uuid(),
  month_id uuid not null references public.months(id) on delete cascade,
  name text not null,
  details text,
  status text not null default 'open' check (status in ('open','done')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists donations_month_idx on public.donations(month_id);
create index if not exists expenses_month_idx on public.expenses(month_id);
create index if not exists cases_month_idx on public.cases(month_id);

-- لا وصول مباشر للجداول: كل شيء يمر عبر الدوال بالأسفل
alter table public.managers enable row level security;
alter table public.sessions enable row level security;
alter table public.months enable row level security;
alter table public.categories enable row level security;
alter table public.donations enable row level security;
alter table public.expenses enable row level security;
alter table public.cases enable row level security;

-- ---------- دوال مساعدة ----------

create or replace function public._mgr(p_token text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v uuid;
begin
  if p_token is null or length(p_token) < 10 then
    raise exception 'AUTH';
  end if;
  select s.manager_id into v
    from public.sessions s
    join public.managers m on m.id = s.manager_id
   where s.token = p_token and s.expires_at > now() and m.is_active;
  if v is null then
    raise exception 'AUTH';
  end if;
  return v;
end $$;

create or replace function public._ensure_month(p_ym text) returns uuid
language plpgsql security definer set search_path = public as $$
declare v uuid;
begin
  if p_ym !~ '^\d{4}-\d{2}$' then
    raise exception 'BAD_MONTH';
  end if;
  select id into v from public.months where ym = p_ym;
  if v is null then
    insert into public.months(ym) values (p_ym) returning id into v;
  end if;
  return v;
end $$;

create or replace function public._summary_json(p_ym text) returns json
language plpgsql security definer set search_path = public as $$
declare m public.months; v_cash numeric; v_spent numeric; v_inkind numeric; v json;
begin
  select * into m from public.months where ym = p_ym;
  if m.id is null then
    return json_build_object('ok', false);
  end if;
  select coalesce(sum(amount),0) into v_cash from public.donations where month_id = m.id and kind = 'cash';
  select coalesce(sum(amount),0) into v_spent from public.expenses where month_id = m.id;
  select coalesce(sum(est_value),0) into v_inkind from public.donations where month_id = m.id and kind = 'inkind';
  select json_agg(row_to_json(t)) into v from (
    select c.name as name, sum(e.amount) as total,
           json_agg(e.description order by e.created_at) filter (where coalesce(trim(e.description),'') <> '') as items
      from public.expenses e
      join public.categories c on c.id = e.category_id
     where e.month_id = m.id
     group by c.name, c.sort_order
     order by c.sort_order, c.name
  ) t;
  return json_build_object(
    'ok', true,
    'ym', m.ym,
    'opening', m.opening_balance,
    'cash_in', v_cash,
    'inkind_value', v_inkind,
    'expenses_total', v_spent,
    'balance', m.opening_balance + v_cash - v_spent,
    'is_closed', m.is_closed,
    'by_category', coalesce(v, '[]'::json),
    'inkind', (
      select coalesce(json_agg(json_build_object('item', d.item_name, 'qty', d.quantity, 'value', d.est_value) order by d.created_at), '[]'::json)
        from public.donations d where d.month_id = m.id and d.kind = 'inkind'
    )
  );
end $$;

-- ---------- الدخول ----------

create or replace function public.login(p_email text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare m public.managers; t text;
begin
  select * into m from public.managers where lower(email) = lower(trim(p_email)) and is_active;
  if m.id is null then
    return json_build_object('ok', false, 'error', 'BAD_LOGIN');
  end if;
  if m.pass_hash <> extensions.crypt(p_password, m.pass_hash) then
    return json_build_object('ok', false, 'error', 'BAD_LOGIN');
  end if;
  delete from public.sessions where expires_at < now();
  t := encode(extensions.gen_random_bytes(24), 'hex');
  insert into public.sessions(token, manager_id) values (t, m.id);
  return json_build_object('ok', true, 'token', t, 'name', coalesce(m.name, m.email), 'email', m.email);
end $$;

create or replace function public.logout(p_token text) returns json
language sql security definer set search_path = public as $$
  delete from public.sessions where token = p_token;
  select json_build_object('ok', true);
$$;

create or replace function public.me(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare m public.managers;
begin
  select * into m from public.managers where id = public._mgr(p_token);
  return json_build_object('ok', true, 'name', coalesce(m.name, m.email), 'email', m.email, 'id', m.id);
end $$;

create or replace function public.change_password(p_token text, p_old text, p_new text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare m public.managers;
begin
  select * into m from public.managers where id = public._mgr(p_token);
  if m.pass_hash <> extensions.crypt(p_old, m.pass_hash) then
    return json_build_object('ok', false, 'error', 'BAD_OLD');
  end if;
  if length(coalesce(p_new,'')) < 8 then
    return json_build_object('ok', false, 'error', 'SHORT');
  end if;
  update public.managers set pass_hash = extensions.crypt(p_new, extensions.gen_salt('bf', 10)) where id = m.id;
  delete from public.sessions where manager_id = m.id and token <> p_token;
  return json_build_object('ok', true);
end $$;

-- ---------- الشهور ----------

create or replace function public.months_list(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare v json;
begin
  perform public._mgr(p_token);
  select coalesce(json_agg(row_to_json(t) order by t.ym desc), '[]'::json) into v from (
    select m.ym,
           m.opening_balance as opening,
           m.is_closed,
           coalesce((select sum(d.amount) from public.donations d where d.month_id = m.id and d.kind = 'cash'), 0) as cash_in,
           coalesce((select sum(e.amount) from public.expenses e where e.month_id = m.id), 0) as spent,
           m.opening_balance
             + coalesce((select sum(d.amount) from public.donations d where d.month_id = m.id and d.kind = 'cash'), 0)
             - coalesce((select sum(e.amount) from public.expenses e where e.month_id = m.id), 0) as balance
      from public.months m
  ) t;
  return json_build_object('ok', true, 'months', v);
end $$;

create or replace function public.month_data(p_token text, p_ym text) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid; m public.months; v json; don json; exp json; cas json; cats json;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  select * into m from public.months where id = mid;

  select coalesce(json_agg(row_to_json(t) order by t.created_at desc), '[]'::json) into don from (
    select d.id, d.kind, d.amount, d.item_name, d.quantity, d.est_value, d.details, d.created_at
      from public.donations d where d.month_id = mid) t;

  select coalesce(json_agg(row_to_json(t) order by t.created_at desc), '[]'::json) into exp from (
    select e.id, e.amount, e.description, e.created_at, c.name as category
      from public.expenses e join public.categories c on c.id = e.category_id
     where e.month_id = mid) t;

  select coalesce(json_agg(row_to_json(t) order by t.created_at desc), '[]'::json) into cas from (
    select k.id, k.name, k.details, k.status, k.created_at, k.updated_at
      from public.cases k where k.month_id = mid) t;

  select coalesce(json_agg(row_to_json(t) order by t.sort_order, t.name), '[]'::json) into cats from (
    select c.id, c.name, c.sort_order,
           coalesce((select sum(e.amount) from public.expenses e where e.category_id = c.id and e.month_id = mid), 0) as total
      from public.categories c) t;

  v := public._summary_json(p_ym);
  return json_build_object(
    'ok', true,
    'month', json_build_object('ym', m.ym, 'opening', m.opening_balance, 'is_closed', m.is_closed, 'note', m.note),
    'totals', v,
    'donations', don,
    'expenses', exp,
    'cases', cas,
    'categories', cats
  );
end $$;

create or replace function public.set_opening(p_token text, p_ym text, p_amount numeric) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  update public.months set opening_balance = coalesce(p_amount, 0) where id = mid;
  return json_build_object('ok', true);
end $$;

create or replace function public.close_month(p_token text, p_ym text) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid; s json; nxt text; nmid uuid; bal numeric;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  s := public._summary_json(p_ym);
  bal := (s->>'balance')::numeric;
  nxt := to_char((to_date(p_ym || '-01','YYYY-MM-DD') + interval '1 month'), 'YYYY-MM');
  nmid := public._ensure_month(nxt);
  update public.months set opening_balance = bal where id = nmid
    and not exists (select 1 from public.donations d where d.month_id = nmid)
    and not exists (select 1 from public.expenses e where e.month_id = nmid);
  update public.months set is_closed = true where id = mid;
  return json_build_object('ok', true, 'next_ym', nxt, 'opening', bal);
end $$;

-- ---------- التبرعات ----------

create or replace function public.add_donation(
  p_token text, p_ym text, p_kind text, p_amount numeric,
  p_item_name text, p_quantity text, p_est_value numeric, p_details text
) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid; nid uuid;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  if p_kind not in ('cash','inkind') then raise exception 'BAD_KIND'; end if;
  if p_kind = 'cash' and coalesce(p_amount,0) <= 0 then raise exception 'BAD_AMOUNT'; end if;
  if p_kind = 'inkind' and coalesce(trim(p_item_name),'') = '' then raise exception 'BAD_ITEM'; end if;
  insert into public.donations(month_id, kind, amount, item_name, quantity, est_value, details)
  values (mid, p_kind,
          case when p_kind='cash' then p_amount else null end,
          case when p_kind='inkind' then trim(p_item_name) else null end,
          case when p_kind='inkind' then nullif(trim(p_quantity),'') else null end,
          case when p_kind='inkind' then p_est_value else null end,
          nullif(trim(p_details),''))
  returning id into nid;
  return json_build_object('ok', true, 'id', nid);
end $$;

create or replace function public.del_donation(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform public._mgr(p_token);
  delete from public.donations where id = p_id;
  return json_build_object('ok', true);
end $$;

-- ---------- الفئات ----------

create or replace function public.add_category(p_token text, p_name text) returns json
language plpgsql security definer set search_path = public as $$
declare nid uuid; v text;
begin
  perform public._mgr(p_token);
  v := trim(coalesce(p_name,''));
  if v = '' then raise exception 'BAD_NAME'; end if;
  insert into public.categories(name, sort_order) values (v, 100)
  on conflict (name) do update set name = excluded.name
  returning id into nid;
  return json_build_object('ok', true, 'id', nid, 'name', v);
end $$;

create or replace function public.del_category(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform public._mgr(p_token);
  if exists (select 1 from public.expenses where category_id = p_id) then
    return json_build_object('ok', false, 'error', 'IN_USE');
  end if;
  delete from public.categories where id = p_id;
  return json_build_object('ok', true);
end $$;

-- ---------- المصروفات ----------

create or replace function public.add_expense(
  p_token text, p_ym text, p_category text, p_amount numeric, p_description text
) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid; cid uuid; nid uuid; v text;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  v := trim(coalesce(p_category,''));
  if v = '' then raise exception 'BAD_CATEGORY'; end if;
  if coalesce(p_amount,0) <= 0 then raise exception 'BAD_AMOUNT'; end if;
  select id into cid from public.categories where name = v;
  if cid is null then
    insert into public.categories(name) values (v) returning id into cid;
  end if;
  insert into public.expenses(month_id, category_id, amount, description)
  values (mid, cid, p_amount, nullif(trim(p_description),''))
  returning id into nid;
  return json_build_object('ok', true, 'id', nid);
end $$;

create or replace function public.del_expense(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform public._mgr(p_token);
  delete from public.expenses where id = p_id;
  return json_build_object('ok', true);
end $$;

-- ---------- الحالات ----------

create or replace function public.add_case(p_token text, p_ym text, p_name text, p_details text) returns json
language plpgsql security definer set search_path = public as $$
declare mid uuid; nid uuid;
begin
  perform public._mgr(p_token);
  mid := public._ensure_month(p_ym);
  if trim(coalesce(p_name,'')) = '' then raise exception 'BAD_NAME'; end if;
  insert into public.cases(month_id, name, details) values (mid, trim(p_name), nullif(trim(p_details),''))
  returning id into nid;
  return json_build_object('ok', true, 'id', nid);
end $$;

create or replace function public.edit_case(
  p_token text, p_id uuid, p_name text, p_details text, p_status text
) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform public._mgr(p_token);
  update public.cases set
    name = coalesce(nullif(trim(p_name),''), name),
    details = nullif(trim(p_details),''),
    status = case when p_status in ('open','done') then p_status else status end,
    updated_at = now()
  where id = p_id;
  return json_build_object('ok', true);
end $$;

create or replace function public.del_case(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
begin
  perform public._mgr(p_token);
  delete from public.cases where id = p_id;
  return json_build_object('ok', true);
end $$;

-- ---------- المديرون ----------

create or replace function public.managers_list(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare v json;
begin
  perform public._mgr(p_token);
  select coalesce(json_agg(json_build_object('id', m.id, 'email', m.email, 'name', m.name, 'is_active', m.is_active, 'created_at', m.created_at) order by m.created_at), '[]'::json)
    into v from public.managers m;
  return json_build_object('ok', true, 'managers', v);
end $$;

create or replace function public.add_manager(p_token text, p_email text, p_name text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public._mgr(p_token);
  if trim(coalesce(p_email,'')) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    return json_build_object('ok', false, 'error', 'BAD_EMAIL');
  end if;
  if length(coalesce(p_password,'')) < 8 then
    return json_build_object('ok', false, 'error', 'SHORT');
  end if;
  if exists (select 1 from public.managers where lower(email) = lower(trim(p_email))) then
    return json_build_object('ok', false, 'error', 'EXISTS');
  end if;
  insert into public.managers(email, name, pass_hash)
  values (lower(trim(p_email)), nullif(trim(p_name),''), extensions.crypt(p_password, extensions.gen_salt('bf', 10)));
  return json_build_object('ok', true);
end $$;

create or replace function public.set_manager_active(p_token text, p_id uuid, p_active boolean) returns json
language plpgsql security definer set search_path = public as $$
declare n int;
begin
  perform public._mgr(p_token);
  select count(*) into n from public.managers where is_active;
  if not p_active and n <= 1 then
    return json_build_object('ok', false, 'error', 'LAST');
  end if;
  update public.managers set is_active = p_active where id = p_id;
  if not p_active then
    delete from public.sessions where manager_id = p_id;
  end if;
  return json_build_object('ok', true);
end $$;

-- ---------- الملخص العام (بدون أسماء) ----------

create or replace function public.public_summary(p_ym text) returns json
language sql security definer set search_path = public as $$
  select public._summary_json(p_ym);
$$;

create or replace function public.public_months() returns json
language sql security definer set search_path = public as $$
  select json_build_object('ok', true, 'months', coalesce(json_agg(m.ym order by m.ym desc), '[]'::json))
    from public.months m;
$$;

-- ---------- الصلاحيات ----------

grant execute on function public.login(text, text) to anon, authenticated;
grant execute on function public.logout(text) to anon, authenticated;
grant execute on function public.me(text) to anon, authenticated;
grant execute on function public.change_password(text, text, text) to anon, authenticated;
grant execute on function public.months_list(text) to anon, authenticated;
grant execute on function public.month_data(text, text) to anon, authenticated;
grant execute on function public.set_opening(text, text, numeric) to anon, authenticated;
grant execute on function public.close_month(text, text) to anon, authenticated;
grant execute on function public.add_donation(text, text, text, numeric, text, text, numeric, text) to anon, authenticated;
grant execute on function public.del_donation(text, uuid) to anon, authenticated;
grant execute on function public.add_category(text, text) to anon, authenticated;
grant execute on function public.del_category(text, uuid) to anon, authenticated;
grant execute on function public.add_expense(text, text, text, numeric, text) to anon, authenticated;
grant execute on function public.del_expense(text, uuid) to anon, authenticated;
grant execute on function public.add_case(text, text, text, text) to anon, authenticated;
grant execute on function public.edit_case(text, uuid, text, text, text) to anon, authenticated;
grant execute on function public.del_case(text, uuid) to anon, authenticated;
grant execute on function public.managers_list(text) to anon, authenticated;
grant execute on function public.add_manager(text, text, text, text) to anon, authenticated;
grant execute on function public.set_manager_active(text, uuid, boolean) to anon, authenticated;
grant execute on function public.public_summary(text) to anon, authenticated;
grant execute on function public.public_months() to anon, authenticated;

revoke execute on function public._mgr(text) from anon, authenticated;
revoke execute on function public._ensure_month(text) from anon, authenticated;
revoke execute on function public._summary_json(text) from anon, authenticated;

-- ---------- بيانات البداية ----------

insert into public.categories(name, sort_order) values
  ('علاج', 10), ('سداد ديون', 20), ('إطعام', 30)
on conflict (name) do nothing;
-- أول مدير: إعداد أول مرة
create or replace function public.setup_state() returns json
language sql security definer set search_path = public as $$
  select json_build_object('ok', true, 'needs_setup', (select count(*) = 0 from public.managers));
$$;

create or replace function public.setup_first_manager(p_email text, p_name text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  if (select count(*) from public.managers) > 0 then
    return json_build_object('ok', false, 'error', 'ALREADY');
  end if;
  if trim(coalesce(p_email,'')) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    return json_build_object('ok', false, 'error', 'BAD_EMAIL');
  end if;
  if length(coalesce(p_password,'')) < 8 then
    return json_build_object('ok', false, 'error', 'SHORT');
  end if;
  insert into public.managers(email, name, pass_hash)
  values (lower(trim(p_email)), nullif(trim(p_name),''), extensions.crypt(p_password, extensions.gen_salt('bf', 10)));
  return json_build_object('ok', true);
end $$;

grant execute on function public.setup_state() to anon, authenticated;
grant execute on function public.setup_first_manager(text, text, text) to anon, authenticated;
