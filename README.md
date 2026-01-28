MineTalk (MindTalk) – Secure Messaging Application
📌 Overview

MineTalk (also known as MindTalk) is a secure and real-time messaging mobile application designed to protect user privacy and sensitive communication. The system uses strong authentication mechanisms, anonymous user identification, end-to-end encryption, and device-based session management to ensure secure communication across mobile devices.

The application is built using a REST API–based backend architecture, making it scalable, secure, and suitable for modern mobile platforms.

🧠 Problem Statement

With the rapid growth of mobile communication, users increasingly share sensitive personal and professional information over messaging applications. However, many existing platforms rely on centralized data storage, weak authentication mechanisms, and insufficient session security, making them vulnerable to data breaches, account hijacking, and privacy violations.
There is a need for a secure messaging system that ensures strong authentication, encrypted communication, device-specific sessions, and anonymous user identification while maintaining ease of use for mobile users.

🎯 Project Objectives

To provide secure user authentication using OTP-based verification

To ensure encrypted communication using symmetric and asymmetric cryptography

To implement device-based session management

To protect user identity using UUID-based identification

To prevent unauthorized access through rate limiting and account lockout

To design a scalable API-driven backend for mobile applications

🏗️ System Architecture

MineTalk follows a Client–Server Architecture:

Client Layer: Mobile Application (Android/iOS)

API Layer: PHP-based REST APIs

Security Layer: Encryption, session handling, rate limiting

Database Layer: MySQL for persistent storage

All client–server communication occurs through secure REST APIs using JSON.

🧰 Technologies Used
Frontend (Mobile Application)

Android (Java / Kotlin)

XML-based UI Design

Material Design Components

QR Code Generator & Scanner

Backend

PHP (RESTful API)

MySQL Database

Apache Server (XAMPP / LAMP)

Security & Cryptography

UUID-based user identification

Argon2ID password hashing

RSA-2048 asymmetric encryption

AES-256 symmetric encryption

Secure session tokens (Bearer Authentication)

Other Tools

SMTP Email (OTP delivery)

Firebase Cloud Messaging (FCM
Cron Jobs (automated cleanup)
Git (Version Control)

🔄 User Flow

User opens the application
Splash screen is displayed
User registers or logs in
OTP verification is completed
Secure session token is generated
Encryption keys are issued
User connects via secure code or QR code
Encrypted chat session begins
User logs out securely

👤 User Modules

Authentication Module
Profile & Identity Module
Secure Chat Module
Session Management Module
Security & Encryption Modul
Logging & Monitoring Module

📦 Module Description
1. Authentication Module
User registration
Login with device validation
OTP verification (registration, login, password reset)
Forgot password and reset password

2. Profile & Identity Module

UUID-based user identity
Secure 128-bit anonymous user code
QR code generation
Profile data retrieval

3. Secure Chat Module

Encrypted message exchange
Device-based communication keys
Real-time messaging support
Message confidentiality protection

4. Session Management Module

Device-specific session tokens
Auto authentication on app launch
30-day session expiry
Secure logout handling

5. Security & Encryption Module

AES-256 symmetric encryption for messages
RSA public/private key usage for secure key exchange
Argon2ID password hashing
Secure encryption key distribution

6. Logging & Monitoring Module

Login and logout logs
Failed authentication tracking
OTP attempt logs
Security event logging
API request logging

🔌 APIs Used
Register API – Creates new user account and sends OTP
OTP Verification API – Verifies OTP for registration and password reset
Login API – Authenticates user and creates session
Auto Authentication API – Logs in user using stored session token
Forgot Password API – Sends OTP for password reset
Reset Password API – Updates user password securely
Logout API – Terminates active session
All APIs use JSON and Bearer Token Authentication.

🔐 Security Features

UUID-based anonymous identification
OTP-based multi-step authentication
Argon2ID password hashing
RSA + AES hybrid encryption
Device-specific session handling
Rate limiting for API protection
Account lockout after multiple failed attempts
Secure API logging and monitoring

✅ Advantages of the System

High-level data confidentiality
Protection against brute-force attacks
Secure multi-device access
No exposure of phone numbers
Scalable backend architecture
Suitable for personal and enterprise communication
