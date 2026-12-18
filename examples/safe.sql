-- The same change as risky.sql, written to run safely on a live database.

SET lock_timeout = '5s';

-- A constant default doesn't rewrite the table (PostgreSQL 11+)
ALTER TABLE orders ADD COLUMN status text DEFAULT 'pending';
ALTER TABLE orders ADD COLUMN public_id uuid;  -- backfill in batches later

-- NOT VALID is instant; VALIDATE checks rows without blocking writes
ALTER TABLE orders
  ADD CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id)
  REFERENCES customers (id) NOT VALID;
ALTER TABLE orders VALIDATE CONSTRAINT fk_orders_customer;

-- Must run outside a transaction
CREATE INDEX CONCURRENTLY idx_orders_customer ON orders (customer_id);
