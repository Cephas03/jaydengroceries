-- Jayden Groceries shared catalogue: run this in Supabase Dashboard > SQL Editor.
-- Creates category/product tables, a user profile/role table, and security policies.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'customer' check (role in ('customer','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.categories (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  emoji text not null default '🛍️',
  created_at timestamptz not null default now()
);

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  category_id uuid not null references public.categories(id) on delete restrict,
  description text not null default '',
  price numeric(10,2) not null check (price >= 0),
  unit text not null default 'each',
  emoji text not null default '🛍️',
  image_url text,
  green_label_certified boolean not null default false,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Automatically create a non-admin profile whenever someone registers.
create or replace function public.create_profile_for_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles (id, email, role)
  values (new.id, new.email, 'customer')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.create_profile_for_new_user();

-- Helper checks role securely from the database, not user-editable metadata.
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  );
$$;

alter table public.profiles enable row level security;
alter table public.categories enable row level security;
alter table public.products enable row level security;

drop policy if exists "Users can read own profile" on public.profiles;
create policy "Users can read own profile" on public.profiles
  for select to authenticated using (id = auth.uid() or public.is_admin());

drop policy if exists "Admins can manage profiles" on public.profiles;
create policy "Admins can manage profiles" on public.profiles
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "Everyone can read categories" on public.categories;
create policy "Everyone can read categories" on public.categories
  for select to anon, authenticated using (true);

drop policy if exists "Admins can add categories" on public.categories;
create policy "Admins can add categories" on public.categories
  for insert to authenticated with check (public.is_admin());

drop policy if exists "Admins can update categories" on public.categories;
create policy "Admins can update categories" on public.categories
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "Admins can delete categories" on public.categories;
create policy "Admins can delete categories" on public.categories
  for delete to authenticated using (public.is_admin());

drop policy if exists "Public can view active products" on public.products;
create policy "Public can view active products" on public.products
  for select to anon, authenticated using (active = true or public.is_admin());

drop policy if exists "Admins can add products" on public.products;
create policy "Admins can add products" on public.products
  for insert to authenticated with check (public.is_admin());

drop policy if exists "Admins can update products" on public.products;
create policy "Admins can update products" on public.products
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "Admins can delete products" on public.products;
create policy "Admins can delete products" on public.products
  for delete to authenticated using (public.is_admin());

-- Starter categories (safe to run more than once).
insert into public.categories (name, emoji) values
  ('Fruits','🍊'), ('Vegetables','🥦'), ('Herbs','🌿'), ('Juices','🧃'), ('Other','🧺')
on conflict (name) do nothing;

-- Sample products: these are demo prices. Replace with real stock and prices.
insert into public.products (name,category_id,description,price,unit,emoji,green_label_certified)
select v.name,c.id,v.description,v.price,v.unit,v.emoji,v.certified
from (values
 ('Cabbage','Vegetables','Fresh, crisp and versatile',10.00,'head','🥬',true),
 ('Tomatoes','Vegetables','Juicy kitchen favourite',12.00,'kg','🍅',false),
 ('Garden Eggs','Vegetables','Fresh local produce',15.00,'kg','🍆',false),
 ('Sweet Pepper','Vegetables','Colourful and full of flavour',18.00,'kg','🫑',true),
 ('Carrots','Vegetables','Crunchy everyday goodness',14.00,'kg','🥕',false),
 ('Mangoes','Fruits','Sweet seasonal selection',20.00,'kg','🥭',true),
 ('Oranges','Fruits','Bright, juicy and refreshing',16.00,'kg','🍊',false),
 ('Bananas','Fruits','A naturally sweet snack',12.00,'bunch','🍌',false),
 ('Pineapple','Fruits','Tropical and refreshing',15.00,'each','🍍',false),
 ('Fresh Mint','Herbs','Fragrant leaves for drinks and meals',8.00,'bunch','🌿',false),
 ('Basil','Herbs','Aromatic fresh herb',8.00,'bunch','🌱',false),
 ('Orange Juice','Juices','Freshly pressed',25.00,'bottle','🧃',false)
) as v(name,category,description,price,unit,emoji,certified)
join public.categories c on c.name=v.category
where not exists (select 1 from public.products p where p.name=v.name);
