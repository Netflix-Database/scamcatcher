<?php

return [
    'app' => [
        'name' => '{{app}}',
        'url' => 'https://{{domain}}',
        'key' => '{{app_key}}',
    ],
    'db' => [
        'dsn' => 'mysql:host={{db_host}};dbname={{db_name}};charset=utf8mb4',
        'username' => '{{db_user}}',
        'password' => '{{db_password}}',
    ],
    'mailer' => [
        'host' => '{{mail_host}}',
        'port' => 587,
        'encryption' => 'tls',
        'username' => '{{mail_user}}',
        'password' => '{{mail_password}}',
    ],
    'redis' => [
        'host' => 'redis.internal',
        'password' => '{{redis_password}}',
    ],
];
