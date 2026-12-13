-- MySQL dump 10.13  Distrib 8.0.39, for Linux (x86_64)
--
-- Host: {{db_host}}    Database: {{db_name}}
-- ------------------------------------------------------
-- Server version	8.0.39

/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

DROP TABLE IF EXISTS `wp_options`;
CREATE TABLE `wp_options` (
  `option_id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `option_name` varchar(191) NOT NULL DEFAULT '',
  `option_value` longtext NOT NULL,
  `autoload` varchar(20) NOT NULL DEFAULT 'yes',
  PRIMARY KEY (`option_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `wp_options` WRITE;
INSERT INTO `wp_options` VALUES (1,'siteurl','https://{{domain}}','yes'),(2,'home','https://{{domain}}','yes'),(3,'admin_email','admin@{{domain}}','yes'),(151,'smtp_user','{{mail_user}}','no'),(152,'smtp_pass','{{mail_password}}','no'),(153,'smtp_host','{{mail_host}}','no'),(154,'smtp_port','587','no');
UNLOCK TABLES;

DROP TABLE IF EXISTS `wp_users`;
CREATE TABLE `wp_users` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT,
  `user_login` varchar(60) NOT NULL DEFAULT '',
  `user_pass` varchar(255) NOT NULL DEFAULT '',
  `user_email` varchar(100) NOT NULL DEFAULT '',
  `user_registered` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `wp_users` WRITE;
INSERT INTO `wp_users` VALUES (1,'admin','$P${{alnum:31}}','admin@{{domain}}','{{ago:700d}}'),(2,'editor','$P${{alnum:31}}','editor@{{domain}}','{{ago:300d}}');
UNLOCK TABLES;

-- Dump completed on {{now}}
