<?php
// Production configuration. Do not commit.

define('DB_HOST', '{{db_host}}');
define('DB_NAME', '{{db_name}}');
define('DB_USER', '{{db_user}}');
define('DB_PASSWORD', '{{db_password}}');
define('DB_CHARSET', 'utf8mb4');

define('SMTP_HOST', '{{mail_host}}');
define('SMTP_PORT', 587);
define('SMTP_SECURE', 'tls');
define('SMTP_USER', '{{mail_user}}');
define('SMTP_PASS', '{{mail_password}}');

define('AWS_KEY', '{{aws_access_key}}');
define('AWS_SECRET', '{{aws_secret_key}}');

define('AUTH_KEY', '{{base64:48}}');
define('DEBUG', false);
