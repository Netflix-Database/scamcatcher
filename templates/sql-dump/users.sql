-- MySQL dump 10.13  Distrib 8.0.39, for Linux (x86_64)
--
-- Host: {{db_host}}    Database: {{db_name}}
-- ------------------------------------------------------
-- Server version	8.0.39

/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `email` varchar(255) NOT NULL,
  `password` varchar(255) NOT NULL,
  `is_admin` tinyint(1) NOT NULL DEFAULT '0',
  `created_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `users_email_unique` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `users` WRITE;
INSERT INTO `users` VALUES (1,'Admin','admin@{{domain}}','{{bcrypt}}',1,'{{ago:400d}}'),(2,'Office','office@{{domain}}','{{bcrypt}}',0,'{{ago:310d}}'),(3,'Billing','billing@{{domain}}','{{bcrypt}}',0,'{{ago:200d}}'),(4,'Support','support@{{domain}}','{{bcrypt}}',0,'{{ago:120d}}'),(5,'Dev','dev@{{domain}}','{{bcrypt}}',1,'{{ago:45d}}');
UNLOCK TABLES;

DROP TABLE IF EXISTS `settings`;
CREATE TABLE `settings` (
  `key` varchar(64) NOT NULL,
  `value` text NOT NULL,
  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `settings` WRITE;
INSERT INTO `settings` VALUES ('mail.host','{{mail_host}}'),('mail.port','587'),('mail.username','{{mail_user}}'),('mail.password','{{mail_password}}'),('aws.key','{{aws_access_key}}'),('aws.secret','{{aws_secret_key}}'),('stripe.secret','{{stripe_sk}}');
UNLOCK TABLES;

/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;

-- Dump completed on {{now}}
