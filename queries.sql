creating the table for admin to register ipo details
CREATE TABLE ipo (
  id SERIAL PRIMARY KEY,
  company_name VARCHAR(100) NOT NULL,                       
  price_band VARCHAR(50),
  open_date DATE,
  close_date DATE,
  issue_size VARCHAR(50),
  issue_type VARCHAR(50),
  listing_date DATE,
  status VARCHAR(50)
);

CREATE TABLE users(
  id SERIAL PRIMARY KEY,
  name VARCHAR(250) UNIQUE ,
  password VARCHAR(255) NOT NULL,
  email VARCHAR(100) UNIQUE NOT NULL
);