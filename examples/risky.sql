-- 2026_12_01_add_order_status.sql
-- Looks harmless. On a big, busy orders table, almost every line here causes an outage.

ALTER TABLE orders ADD COLUMN status text NOT NULL;
ALTER TABLE orders ADD COLUMN public_id uuid DEFAULT gen_random_uuid();

CREATE INDEX idx_orders_customer ON orders (customer_id);

ALTER TABLE orders
  ADD CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES customers (id);

UPDATE orders SET status = 'pending';

ALTER TABLE customers DROP COLUMN legacy_notes;
