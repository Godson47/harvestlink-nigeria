-- HarvestLink Nigeria admin foundation. Apply only to the dedicated HarvestLink Supabase project.
create extension if not exists pgcrypto;
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create table if not exists public.user_profiles (
 user_id uuid primary key references auth.users(id) on delete cascade,
 full_name text not null default '', email text not null default '', phone text not null default '',
 account_type text not null default 'buyer' check(account_type in ('buyer','seller','logistics')),
 role text not null default 'member' check(role in ('member','admin','super_admin')),
 status text not null default 'active' check(status in ('active','suspended')),
 created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.products (
 id uuid primary key default gen_random_uuid(), seller_id uuid references auth.users(id) on delete set null,
 name text not null, category text not null, description text not null default '',
 price_ngn numeric(14,2) not null default 0 check(price_ngn>=0), unit text not null default 'kg',
 quantity numeric(14,2) not null default 0 check(quantity>=0), location text not null default '',
 image_url text, status text not null default 'draft' check(status in ('draft','active','paused','sold_out','rejected')),
 harvest_date date, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.orders (
 id uuid primary key default gen_random_uuid(),
 order_number text not null unique default ('HL-'||upper(substr(replace(gen_random_uuid()::text,'-',''),1,10))),
 buyer_id uuid references auth.users(id) on delete set null, seller_id uuid references auth.users(id) on delete set null,
 product_id uuid references public.products(id) on delete set null, product_name text not null,
 quantity numeric(14,2) not null check(quantity>0), unit text not null default 'kg',
 unit_price_ngn numeric(14,2) not null default 0 check(unit_price_ngn>=0),
 total_ngn numeric(14,2) not null default 0 check(total_ngn>=0), delivery_address text not null default '',
 buyer_note text not null default '',
 status text not null default 'pending' check(status in ('pending','confirmed','processing','ready_for_dispatch','in_transit','delivered','cancelled','disputed')),
 payment_status text not null default 'unpaid' check(payment_status in ('unpaid','pending','paid','refunded','failed')),
 created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.reports (
 id uuid primary key default gen_random_uuid(), reporter_id uuid references auth.users(id) on delete set null,
 target_type text not null check(target_type in ('product','user','order','other')), target_id text,
 reason text not null, details text not null default '',
 status text not null default 'open' check(status in ('open','investigating','resolved','dismissed')),
 admin_notes text not null default '', created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.admin_activity (
 id bigint generated always as identity primary key, actor_id uuid references auth.users(id) on delete set null,
 actor_email text not null default '', action text not null, entity_type text not null default '',
 entity_id text not null default '', details jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);

create or replace function private.is_harvestlink_admin() returns boolean
language sql stable security definer set search_path = ''
as $$ select exists(select 1 from public.user_profiles p where p.user_id=(select auth.uid()) and p.role in ('admin','super_admin') and p.status='active'); $$;
revoke all on function private.is_harvestlink_admin() from public,anon;
grant execute on function private.is_harvestlink_admin() to authenticated;

create or replace function public.harvestlink_touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$ begin new.updated_at=now(); return new; end; $$;
drop trigger if exists user_profiles_touch_updated_at on public.user_profiles;
create trigger user_profiles_touch_updated_at before update on public.user_profiles for each row execute function public.harvestlink_touch_updated_at();
drop trigger if exists products_touch_updated_at on public.products;
create trigger products_touch_updated_at before update on public.products for each row execute function public.harvestlink_touch_updated_at();
drop trigger if exists orders_touch_updated_at on public.orders;
create trigger orders_touch_updated_at before update on public.orders for each row execute function public.harvestlink_touch_updated_at();
drop trigger if exists reports_touch_updated_at on public.reports;
create trigger reports_touch_updated_at before update on public.reports for each row execute function public.harvestlink_touch_updated_at();

create or replace function public.harvestlink_new_user_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
 insert into public.user_profiles(user_id,full_name,email,account_type)
 values(new.id,coalesce(new.raw_user_meta_data->>'full_name',''),coalesce(new.email,''),
 case when new.raw_user_meta_data->>'account_type' in ('buyer','seller','logistics') then new.raw_user_meta_data->>'account_type' else 'buyer' end)
 on conflict(user_id) do nothing;
 return new;
end; $$;
drop trigger if exists on_auth_user_created_harvestlink on auth.users;
create trigger on_auth_user_created_harvestlink after insert on auth.users for each row execute function public.harvestlink_new_user_profile();

alter table public.user_profiles enable row level security;
alter table public.products enable row level security;
alter table public.orders enable row level security;
alter table public.reports enable row level security;
alter table public.admin_activity enable row level security;
revoke all on public.user_profiles,public.products,public.orders,public.reports,public.admin_activity from anon,authenticated;
grant select on public.products to anon,authenticated;
grant select,insert,update,delete on public.products to authenticated;
grant select,update on public.user_profiles to authenticated;
grant select,insert,update on public.orders to authenticated;
grant select,insert,update on public.reports to authenticated;
grant select,insert on public.admin_activity to authenticated;
grant usage,select on sequence public.admin_activity_id_seq to authenticated;

create policy "Public can view active products" on public.products for select to anon,authenticated using(status='active');
create policy "Admins manage products" on public.products for all to authenticated using((select private.is_harvestlink_admin())) with check((select private.is_harvestlink_admin()));
create policy "Users read own profile or admins read all" on public.user_profiles for select to authenticated using(user_id=(select auth.uid()) or (select private.is_harvestlink_admin()));
create policy "Admins manage profiles" on public.user_profiles for update to authenticated using((select private.is_harvestlink_admin())) with check((select private.is_harvestlink_admin()));
create policy "Order participants or admins read orders" on public.orders for select to authenticated using(buyer_id=(select auth.uid()) or seller_id=(select auth.uid()) or (select private.is_harvestlink_admin()));
create policy "Buyers create own orders" on public.orders for insert to authenticated with check(buyer_id=(select auth.uid()));
create policy "Admins update orders" on public.orders for update to authenticated using((select private.is_harvestlink_admin())) with check((select private.is_harvestlink_admin()));
create policy "Reporter or admins read reports" on public.reports for select to authenticated using(reporter_id=(select auth.uid()) or (select private.is_harvestlink_admin()));
create policy "Signed-in users submit reports" on public.reports for insert to authenticated with check(reporter_id=(select auth.uid()));
create policy "Admins manage reports" on public.reports for update to authenticated using((select private.is_harvestlink_admin())) with check((select private.is_harvestlink_admin()));
create policy "Admins read activity" on public.admin_activity for select to authenticated using((select private.is_harvestlink_admin()));
create policy "Admins write activity" on public.admin_activity for insert to authenticated with check((select private.is_harvestlink_admin()));

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('harvestlink-product-images','harvestlink-product-images',true,5242880,array['image/jpeg','image/png','image/webp'])
on conflict(id) do nothing;
create policy "Public reads HarvestLink product images" on storage.objects for select to anon,authenticated using(bucket_id='harvestlink-product-images');
create policy "Admins upload HarvestLink product images" on storage.objects for insert to authenticated with check(bucket_id='harvestlink-product-images' and (select private.is_harvestlink_admin()));
create policy "Admins update HarvestLink product images" on storage.objects for update to authenticated using(bucket_id='harvestlink-product-images' and (select private.is_harvestlink_admin())) with check(bucket_id='harvestlink-product-images' and (select private.is_harvestlink_admin()));
create policy "Admins delete HarvestLink product images" on storage.objects for delete to authenticated using(bucket_id='harvestlink-product-images' and (select private.is_harvestlink_admin()));
