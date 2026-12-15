-- CanteenCard schema + seed. Loaded by postgres on first start
-- (docker-entrypoint-initdb.d). Runs only when the data volume is empty.

DROP TABLE IF EXISTS transactions, users CASCADE;

CREATE TABLE users (
    id       SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role     TEXT NOT NULL,                 -- 'student' | 'cashier' | 'admin'
    balance  NUMERIC(8,2) NOT NULL DEFAULT 0
);

CREATE TABLE transactions (
    id         SERIAL PRIMARY KEY,
    kind       TEXT NOT NULL,               -- 'transfer' | 'topup'
    from_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    to_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
    amount     NUMERIC(8,2) NOT NULL,
    message    TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    revoked_at TIMESTAMP NOT NULL DEFAULT now(),
    expires_at BIGINT NOT NULL
);

-- admin (id 1), cashiers (ids 2..3)
-- Q6: salted scrypt hashes. Privileged demo passwords are rotated; see private local credential note (not committed).
INSERT INTO users (username,password,role,balance) VALUES ('admin','scrypt:32768:8:1$nokxCVwzYyboJeEb$e946125e1ad2f2e42ea060fd95ffe75fcab5e102944c9fe5aabd029e8f9b841ce1aa9a9b664d63fe8efb826cd9b3e519f9d82ae9bbf841cf348dcb0ddf934370','admin',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.wu','scrypt:32768:8:1$QWYKwnosMpLWB0tD$b6761aee529d50a023866ed47ddc7499385842530457ad7e2ca4563e58b10ba705ebcdbd9bd5c591e7d1ecb91eac0440c04d07933c211400e3c2e647b88b0379','cashier',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.diaz','scrypt:32768:8:1$AIeDbvDGUQfEI6i5$ba670e2dbdaf40f3fc1bdd22c2f30106383858bb15582eae6ceccfce11c86cf3da209e4e60251b436cb191ccdb8126674a0e91ee6d8ef9e191e3785d69f4a816','cashier',0);

-- students (ids 4..15)
INSERT INTO users (username,password,role,balance) VALUES ('alice','scrypt:32768:8:1$pMJKs0yXmRdJ77KK$9ef53788372e982154e486cbbe95feb7801ddeaf22197ed7ec738baab0fb91a399a7f499791df4b41e803f9aeb95794660c958e132fbe59ca681fc99ad6f9959','student',20.00);
INSERT INTO users (username,password,role,balance) VALUES ('bob','scrypt:32768:8:1$zzFi2KzfYNkD913e$471d3564ab561c91f2236733e5971dd970131673862b276f13c7ae287b0627c0dc5c13f89439c637a1bc2b92bdcd59f7edbb92faab71ff91174c9215a7289739','student',12.50);
INSERT INTO users (username,password,role,balance) VALUES ('carol','scrypt:32768:8:1$pa6w0kPouwu6jtnL$247dc49b1bd33746fb0d5d8849e7e8ea5f702423b0a94d947acb8fc8f2bdb19f5a7c4cff0b193b592cd2c6b5818d544cb1ef49bafcea4adf1ba61db04073b1e5','student',31.00);
INSERT INTO users (username,password,role,balance) VALUES ('dave','scrypt:32768:8:1$CF7WaRPApEt8UJ2U$185715de8cc3c00367ea310da66ad6606943db9ac4067cb3eba4c818decb3af13e3ff92235d1a34dacb03084509c20053b6d484e6d9dc279e4aaac1881fcf1dc','student',8.20);
INSERT INTO users (username,password,role,balance) VALUES ('eve','scrypt:32768:8:1$HAY7OnUgnPnzA29f$334a4702af8b468abdbc353fc73fbe5d4080c49c1ecea10f9c3d4071ae342a81fe34b5c211526b41ec26654c9549b91a4de2d97a43d79a8af5ee76a08c8c5a44','student',45.00);
INSERT INTO users (username,password,role,balance) VALUES ('frank','scrypt:32768:8:1$RE5pbsFjlxuQDqcp$1ea30c30d42a4f7634d2905c631e64d140ad04ac352badaba5dae8ed8893624105f29c23797b1b404f03d92b491a5d454e4c66c01a6018b6589cf42ac2178a2a','student',3.80);
INSERT INTO users (username,password,role,balance) VALUES ('grace','scrypt:32768:8:1$5lDUVVMTehcZPRZg$d8a135e6dd37ffb8ffbd452d7e6d054b82f682b967f12fc437aa07ef446e441074968240ea26d7dc97657900b16332d144c0a155b1d252fc99277ff541857687','student',17.40);
INSERT INTO users (username,password,role,balance) VALUES ('heidi','scrypt:32768:8:1$H1y7IY7BxP23t9mi$b8f6925221e3749c92d96e0f1f46b45439f4ab61f5ce01138166725090d0c851c5cacee3e21fd18db6b54e3e5b40740e51c556295372b1de4144a58e274950f9','student',22.00);
INSERT INTO users (username,password,role,balance) VALUES ('ivan','scrypt:32768:8:1$R5yom38Ss7A9vKOn$f67f3d7adcefc252d252bca761aed3b8546a75c10d2f53ce413c782f0ef56d8e20c2d1c9d7a66eddff54081bf4f2b477d0f49754c32b740089fd9f8f9a355ffa','student',9.90);
INSERT INTO users (username,password,role,balance) VALUES ('judy','scrypt:32768:8:1$U0lTV6zhUipK4fVI$8a7fecbeda3483cd95d7cf4d66188b0093a37c9b500c4d2189e7a676a57a27b5190a3527b4ed85de45e4b741d22b6a00f9e397d821066065f97de3c0533d96a3','student',60.00);
INSERT INTO users (username,password,role,balance) VALUES ('mallory','scrypt:32768:8:1$WDc0tADgWkNHbJsd$cad966df1052a77f07f296c54feeee4c67bef381f6823865876199de9ce7c1136a66a7b9931c77be011685f51497bbf471a765a9795e3a369725b6cb8025897f','student',14.30);
INSERT INTO users (username,password,role,balance) VALUES ('niaj','scrypt:32768:8:1$vA9aF4BkeflRFpnr$7097c1661f68da6cd2ab44d43c34428edb09861a60db39267f560d3af07d3f69c7cac1e94dc43c049ba2cab81c5a94a94e27aae91bc4a983b697a68783ae6d07','student',27.75);

-- transactions (ids 1..25)
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,6,4.50,'Thanks for lunch!',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '1 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,7,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '2 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',4,5,3.00,'Coffee',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '3 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,8,15.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '4 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,10,6.20,'Pizza share',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '5 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,12,2.50,'Bubble tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '6 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,13,30.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '7 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,15,5.00,'Sorry I was late',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '8 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,4,7.50,'Noodles on Tuesday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '9 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',7,8,1.80,'Vending machine',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '10 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,5,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '11 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',10,11,9.00,'Birthday cake, my part',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '12 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',12,13,4.00,'Dumplings',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '13 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,9,5.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '14 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',13,14,12.00,'Group dinner',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '15 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',15,6,3.30,'Sandwich',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '16 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,10,25.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '17 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',8,9,2.00,'You forgot your card again',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '18 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,7,6.50,'Hot pot',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '19 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,15,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '20 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,5,1.50,'Tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '21 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,10,8.00,'Salad and dessert',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '22 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,12,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '23 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,13,4.20,'Thanks for yesterday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '24 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,11,3.00,'Breakfast',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '25 days');
