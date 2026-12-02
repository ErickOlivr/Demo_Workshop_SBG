-- Rode UMA vez, a partir do psql local conectado ao RDS (passo 2 do roteiro)
CREATE TABLE IF NOT EXISTS coffees (
    id         SERIAL PRIMARY KEY,
    name       TEXT          NOT NULL,
    origin     TEXT          NOT NULL DEFAULT '',
    roast      TEXT          NOT NULL DEFAULT 'media'
                             CHECK (roast IN ('clara', 'media', 'escura')),
    price      NUMERIC(8, 2) NOT NULL CHECK (price >= 0),
    stock      INTEGER       NOT NULL DEFAULT 0 CHECK (stock >= 0),
    created_at TIMESTAMPTZ   NOT NULL DEFAULT now()
);

-- Cardápio inicial (só entra se a tabela estiver vazia)
INSERT INTO coffees (name, origin, roast, price, stock)
SELECT * FROM (VALUES
    ('Bourbon Amarelo', 'Mantiqueira de Minas, BR', 'media',  38.90, 40),
    ('Geisha Lavado',   'Chiriquí, Panamá',         'clara', 129.00,  8),
    ('Sul de Minas',    'Carmo de Minas, BR',       'escura', 29.50, 60)
) AS v(name, origin, roast, price, stock)
WHERE NOT EXISTS (SELECT 1 FROM coffees);