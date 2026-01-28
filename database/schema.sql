-- MindTalk Database Schema
-- Secure User Management System with UUID, Encryption, and Session Tracking
-- Created: December 10, 2025

-- ====================================
-- Users Table
-- ====================================
CREATE TABLE IF NOT EXISTS users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    uuid CHAR(36) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    salt VARCHAR(64) NOT NULL,
    secure_code_128bit CHAR(32) NOT NULL COMMENT '128-bit anonymous secure code (32 hex chars)',
    encryption_key VARCHAR(64) NOT NULL COMMENT 'User-specific encryption key',
    communication_key VARCHAR(128) NOT NULL COMMENT 'Mobile-DB communication key',
    full_name VARCHAR(255),
    phone VARCHAR(20),
    is_verified TINYINT(1) DEFAULT 0 COMMENT '1=email verified, 0=not verified',
    is_active TINYINT(1) DEFAULT 1 COMMENT '1=active, 0=suspended',
    account_status ENUM('pending', 'active', 'suspended', 'deleted') DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    last_login TIMESTAMP NULL,
    last_activity TIMESTAMP NULL,
    failed_login_attempts INT DEFAULT 0,
    lockout_until TIMESTAMP NULL,
    password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_uuid (uuid),
    INDEX idx_email (email),
    INDEX idx_username (username),
    INDEX idx_secure_code (secure_code_128bit),
    INDEX idx_account_status (account_status),
    INDEX idx_is_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Sessions Table (Mobile App Sessions)
-- ====================================
CREATE TABLE IF NOT EXISTS sessions (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    session_token VARCHAR(128) NOT NULL UNIQUE,
    user_id INT UNSIGNED NOT NULL,
    user_uuid CHAR(36) NOT NULL,
    device_id VARCHAR(255) NOT NULL COMMENT 'Unique mobile device identifier',
    device_name VARCHAR(255),
    device_os VARCHAR(50) COMMENT 'Android/iOS version',
    app_version VARCHAR(20),
    fcm_token TEXT COMMENT 'Firebase Cloud Messaging token',
    ip_address VARCHAR(45),
    user_agent TEXT,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_session_token (session_token),
    INDEX idx_user_id (user_id),
    INDEX idx_device_id (device_id),
    INDEX idx_expires_at (expires_at),
    INDEX idx_is_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Login Logs Table (Activity Tracking)
-- ====================================
CREATE TABLE IF NOT EXISTS login_logs (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    user_uuid CHAR(36) NULL,
    email VARCHAR(255),
    action_type ENUM('login_success', 'login_failed', 'logout', 'auto_auth', 'session_expired', 'account_locked') NOT NULL,
    ip_address VARCHAR(45),
    device_id VARCHAR(255),
    device_name VARCHAR(255),
    device_os VARCHAR(50),
    user_agent TEXT,
    location_country VARCHAR(100),
    location_city VARCHAR(100),
    reason TEXT COMMENT 'Reason for failed login or other actions',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_id (user_id),
    INDEX idx_user_uuid (user_uuid),
    INDEX idx_action_type (action_type),
    INDEX idx_created_at (created_at),
    INDEX idx_ip_address (ip_address)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- OTP Table (One-Time Passwords)
-- ====================================
CREATE TABLE IF NOT EXISTS otp_codes (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    email VARCHAR(255) NOT NULL,
    otp_code CHAR(6) NOT NULL,
    otp_hash VARCHAR(255) NOT NULL COMMENT 'Hashed OTP for security',
    otp_type ENUM('registration', 'forgot_password', 'email_verification', 'login_2fa') NOT NULL,
    is_used TINYINT(1) DEFAULT 0,
    attempts INT DEFAULT 0 COMMENT 'Number of verification attempts',
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_email (email),
    INDEX idx_otp_type (otp_type),
    INDEX idx_is_used (is_used),
    INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Communication Keys Table
-- ====================================
CREATE TABLE IF NOT EXISTS communication_keys (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    user_uuid CHAR(36) NOT NULL,
    device_id VARCHAR(255) NOT NULL,
    public_key TEXT NOT NULL COMMENT 'Public key for encryption',
    private_key_encrypted TEXT NOT NULL COMMENT 'Encrypted private key',
    symmetric_key VARCHAR(128) NOT NULL COMMENT 'AES-256 symmetric key',
    key_version INT DEFAULT 1,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NULL,
    rotated_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_device (user_id, device_id),
    INDEX idx_user_uuid (user_uuid),
    INDEX idx_device_id (device_id),
    INDEX idx_is_active (is_active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Password Reset Tokens
-- ====================================
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    token VARCHAR(128) NOT NULL UNIQUE,
    token_hash VARCHAR(255) NOT NULL,
    is_used TINYINT(1) DEFAULT 0,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_token (token),
    INDEX idx_user_id (user_id),
    INDEX idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- API Request Logs (Security Monitoring)
-- ====================================
CREATE TABLE IF NOT EXISTS api_logs (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    endpoint VARCHAR(255) NOT NULL,
    method VARCHAR(10) NOT NULL,
    ip_address VARCHAR(45),
    user_agent TEXT,
    request_data TEXT COMMENT 'Sanitized request parameters',
    response_code INT,
    response_message TEXT,
    execution_time DECIMAL(10, 4) COMMENT 'Time in seconds',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_id (user_id),
    INDEX idx_endpoint (endpoint),
    INDEX idx_created_at (created_at),
    INDEX idx_ip_address (ip_address)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Security Events Log
-- ====================================
CREATE TABLE IF NOT EXISTS security_events (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    event_type ENUM('suspicious_login', 'multiple_failed_attempts', 'account_locked', 'unauthorized_access', 'password_changed', 'email_changed', 'key_rotation') NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
    description TEXT,
    ip_address VARCHAR(45),
    metadata JSON COMMENT 'Additional event data',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_id (user_id),
    INDEX idx_event_type (event_type),
    INDEX idx_severity (severity),
    INDEX idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- User Preferences
-- ====================================
CREATE TABLE IF NOT EXISTS user_preferences (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL UNIQUE,
    notification_enabled TINYINT(1) DEFAULT 1,
    email_notifications TINYINT(1) DEFAULT 1,
    push_notifications TINYINT(1) DEFAULT 1,
    two_factor_enabled TINYINT(1) DEFAULT 0,
    theme VARCHAR(20) DEFAULT 'light',
    language VARCHAR(10) DEFAULT 'en',
    timezone VARCHAR(50) DEFAULT 'UTC',
    preferences_data JSON COMMENT 'Additional app preferences',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Views for Analytics
-- ====================================
CREATE OR REPLACE VIEW active_sessions_view AS
SELECT 
    s.id,
    s.session_token,
    u.uuid,
    u.email,
    u.username,
    s.device_name,
    s.device_os,
    s.ip_address,
    s.last_activity,
    s.expires_at
FROM sessions s
JOIN users u ON s.user_id = u.id
WHERE s.is_active = 1 AND s.expires_at > NOW();

CREATE OR REPLACE VIEW user_login_summary AS
SELECT 
    u.id,
    u.uuid,
    u.email,
    u.username,
    u.last_login,
    COUNT(ll.id) as total_logins,
    SUM(CASE WHEN ll.action_type = 'login_failed' THEN 1 ELSE 0 END) as failed_attempts,
    MAX(ll.created_at) as last_activity_log
FROM users u
LEFT JOIN login_logs ll ON u.id = ll.user_id
GROUP BY u.id;

-- ====================================
-- Stored Procedures
-- ====================================

DELIMITER //

-- Procedure to clean expired sessions
CREATE PROCEDURE IF NOT EXISTS cleanup_expired_sessions()
BEGIN
    DELETE FROM sessions WHERE expires_at < NOW();
    DELETE FROM otp_codes WHERE expires_at < NOW();
    DELETE FROM password_reset_tokens WHERE expires_at < NOW();
END //

-- Procedure to deactivate all user sessions
CREATE PROCEDURE IF NOT EXISTS deactivate_user_sessions(IN p_user_id INT)
BEGIN
    UPDATE sessions SET is_active = 0 WHERE user_id = p_user_id;
END //

DELIMITER ;

-- ====================================
-- Initial Configuration Data
-- ====================================
-- You can add default admin user or configuration here if needed

-- ====================================
-- Grant Permissions (adjust as needed)
-- ====================================
-- GRANT SELECT, INSERT, UPDATE, DELETE ON mindtalk_db.* TO 'mindtalk_user'@'localhost' IDENTIFIED BY 'your_secure_password';

-- ====================================
-- Comments and Documentation
-- ====================================
-- This schema provides:
-- 1. UUID-based user identification
-- 2. Secure password hashing with salt
-- 3. 128-bit anonymous secure codes
-- 4. Encryption/communication keys per device
-- 5. Comprehensive session management for mobile apps
-- 6. Complete login/activity logging
-- 7. OTP system for registration and password reset
-- 8. Security event tracking
-- 9. API request logging
-- 10. Auto-cleanup procedures for expired data
