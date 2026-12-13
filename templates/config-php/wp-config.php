<?php
define( 'DB_NAME', '{{db_name}}' );
define( 'DB_USER', '{{db_user}}' );
define( 'DB_PASSWORD', '{{db_password}}' );
define( 'DB_HOST', '{{db_host}}' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',         '{{base64:48}}' );
define( 'SECURE_AUTH_KEY',  '{{base64:48}}' );
define( 'LOGGED_IN_KEY',    '{{base64:48}}' );
define( 'NONCE_KEY',        '{{base64:48}}' );
define( 'AUTH_SALT',        '{{base64:48}}' );
define( 'SECURE_AUTH_SALT', '{{base64:48}}' );
define( 'LOGGED_IN_SALT',   '{{base64:48}}' );
define( 'NONCE_SALT',       '{{base64:48}}' );

define( 'WPMS_ON', true );
define( 'WPMS_SMTP_HOST', '{{mail_host}}' );
define( 'WPMS_SMTP_PORT', 587 );
define( 'WPMS_SSL', 'tls' );
define( 'WPMS_SMTP_AUTH', true );
define( 'WPMS_SMTP_USER', '{{mail_user}}' );
define( 'WPMS_SMTP_PASS', '{{mail_password}}' );

$table_prefix = 'wp_';

define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

require_once ABSPATH . 'wp-settings.php';
