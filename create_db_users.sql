CREATE DATABASE IF NOT EXISTS finance_lab
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

-- 1. Lecteur DB user
CREATE USER IF NOT EXISTS 'fl_lecteur'@'%' IDENTIFIED BY 'ChangeMe_Lecteur_2026!';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'fl_lecteur'@'%';
GRANT SELECT ON finance_lab.clients TO 'fl_lecteur'@'%';
GRANT SELECT ON finance_lab.comptes TO 'fl_lecteur'@'%';
GRANT SELECT ON finance_lab.transactions TO 'fl_lecteur'@'%';
GRANT SELECT (id, login, mot_de_passe, role) ON finance_lab.utilisateurs TO 'fl_lecteur'@'%';

-- 2. Gestionnaire DB user
CREATE USER IF NOT EXISTS 'fl_gestionnaire'@'%' IDENTIFIED BY 'ChangeMe_Gestionnaire_2026!';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'fl_gestionnaire'@'%';
GRANT SELECT, INSERT, UPDATE ON finance_lab.clients TO 'fl_gestionnaire'@'%';
GRANT SELECT, UPDATE ON finance_lab.comptes TO 'fl_gestionnaire'@'%';
GRANT SELECT, INSERT ON finance_lab.transactions TO 'fl_gestionnaire'@'%';

-- 3. Admin DB user
CREATE USER IF NOT EXISTS 'fl_admin'@'%' IDENTIFIED BY 'ChangeMe_Admin_2026!';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'fl_admin'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON finance_lab.clients TO 'fl_admin'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON finance_lab.comptes TO 'fl_admin'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON finance_lab.transactions TO 'fl_admin'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON finance_lab.utilisateurs TO 'fl_admin'@'%';

FLUSH PRIVILEGES;
