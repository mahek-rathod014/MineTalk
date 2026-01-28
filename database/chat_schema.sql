-- ====================================
-- Anonymous End-to-End Encrypted Chat System
-- Database Schema Extension for MindTalk
-- ====================================

-- ====================================
-- Chat Rooms Table
-- Stores anonymous chat connections between users
-- ====================================
CREATE TABLE IF NOT EXISTS chat_rooms (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    chat_uuid CHAR(36) NOT NULL UNIQUE COMMENT 'Unique chat identifier',
    initiator_id INT UNSIGNED NOT NULL COMMENT 'User who started the chat',
    initiator_code CHAR(32) NOT NULL COMMENT 'Initiator secure_code_128bit',
    recipient_id INT UNSIGNED NOT NULL COMMENT 'User being contacted',
    recipient_code CHAR(32) NOT NULL COMMENT 'Recipient secure_code_128bit',
    chat_name VARCHAR(255) NULL COMMENT 'Optional chat name',
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_message_at TIMESTAMP NULL,
    initiator_deleted_at TIMESTAMP NULL COMMENT 'Soft delete for initiator',
    recipient_deleted_at TIMESTAMP NULL COMMENT 'Soft delete for recipient',
    FOREIGN KEY (initiator_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_chat (initiator_id, recipient_id),
    INDEX idx_chat_uuid (chat_uuid),
    INDEX idx_initiator_id (initiator_id),
    INDEX idx_recipient_id (recipient_id),
    INDEX idx_is_active (is_active),
    INDEX idx_last_message_at (last_message_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Messages Table
-- Stores encrypted messages with RSA public key encryption
-- ====================================
CREATE TABLE IF NOT EXISTS messages (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    message_uuid CHAR(36) NOT NULL UNIQUE COMMENT 'Unique message identifier',
    chat_id INT UNSIGNED NOT NULL,
    sender_id INT UNSIGNED NOT NULL,
    receiver_id INT UNSIGNED NOT NULL,
    encrypted_content TEXT NOT NULL COMMENT 'Message encrypted with receiver public key',
    message_type ENUM('text', 'image', 'file', 'audio', 'video') DEFAULT 'text',
    content_hash VARCHAR(64) NOT NULL COMMENT 'SHA256 hash for integrity verification',
    sender_public_key_id INT UNSIGNED NULL COMMENT 'Reference to sender communication_keys',
    receiver_public_key_id INT UNSIGNED NULL COMMENT 'Reference to receiver communication_keys',
    encryption_algorithm VARCHAR(50) DEFAULT 'RSA-2048' COMMENT 'Encryption algorithm used',
    is_read TINYINT(1) DEFAULT 0,
    read_at TIMESTAMP NULL,
    is_deleted_by_sender TINYINT(1) DEFAULT 0,
    is_deleted_by_receiver TINYINT(1) DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    edited_at TIMESTAMP NULL,
    FOREIGN KEY (chat_id) REFERENCES chat_rooms(id) ON DELETE CASCADE,
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (receiver_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (sender_public_key_id) REFERENCES communication_keys(id) ON DELETE SET NULL,
    FOREIGN KEY (receiver_public_key_id) REFERENCES communication_keys(id) ON DELETE SET NULL,
    INDEX idx_message_uuid (message_uuid),
    INDEX idx_chat_id (chat_id),
    INDEX idx_sender_id (sender_id),
    INDEX idx_receiver_id (receiver_id),
    INDEX idx_is_read (is_read),
    INDEX idx_created_at (created_at),
    INDEX idx_chat_created (chat_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Chat Participants Table
-- Tracks user participation and typing status
-- ====================================
CREATE TABLE IF NOT EXISTS chat_participants (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    chat_id INT UNSIGNED NOT NULL,
    user_id INT UNSIGNED NOT NULL,
    user_secure_code CHAR(32) NOT NULL,
    joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TIMESTAMP NULL,
    is_typing TINYINT(1) DEFAULT 0,
    typing_at TIMESTAMP NULL,
    unread_count INT DEFAULT 0,
    is_muted TINYINT(1) DEFAULT 0,
    is_blocked TINYINT(1) DEFAULT 0,
    FOREIGN KEY (chat_id) REFERENCES chat_rooms(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_chat_user (chat_id, user_id),
    INDEX idx_chat_id (chat_id),
    INDEX idx_user_id (user_id),
    INDEX idx_last_seen_at (last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Message Delivery Status Table
-- Tracks message delivery and encryption status
-- ====================================
CREATE TABLE IF NOT EXISTS message_delivery (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    message_id BIGINT UNSIGNED NOT NULL,
    user_id INT UNSIGNED NOT NULL,
    status ENUM('sent', 'delivered', 'read', 'failed') DEFAULT 'sent',
    delivered_at TIMESTAMP NULL,
    read_at TIMESTAMP NULL,
    decryption_failed TINYINT(1) DEFAULT 0 COMMENT 'Indicates decryption error',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_message_user (message_id, user_id),
    INDEX idx_message_id (message_id),
    INDEX idx_user_id (user_id),
    INDEX idx_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ====================================
-- Views for Easy Data Access
-- ====================================

-- View: Active Chats with Last Message
CREATE OR REPLACE VIEW v_active_chats AS
SELECT 
    cr.id AS chat_id,
    cr.chat_uuid,
    cr.initiator_id,
    cr.recipient_id,
    cr.last_message_at,
    cr.created_at AS chat_created_at,
    CASE 
        WHEN cp1.user_id = cr.initiator_id THEN cr.recipient_code
        ELSE cr.initiator_code
    END AS other_user_code,
    cp1.user_id AS viewer_user_id,
    cp1.unread_count,
    cp1.is_muted,
    m.encrypted_content AS last_message_encrypted,
    m.message_type AS last_message_type,
    m.created_at AS last_message_time,
    m.sender_id AS last_message_sender_id
FROM chat_rooms cr
JOIN chat_participants cp1 ON cr.id = cp1.chat_id
LEFT JOIN messages m ON m.id = (
    SELECT id FROM messages 
    WHERE chat_id = cr.id 
    ORDER BY created_at DESC 
    LIMIT 1
)
WHERE cr.is_active = 1
    AND (
        (cp1.user_id = cr.initiator_id AND cr.initiator_deleted_at IS NULL) OR
        (cp1.user_id = cr.recipient_id AND cr.recipient_deleted_at IS NULL)
    );

-- ====================================
-- Stored Procedures
-- ====================================

-- Procedure: Get or Create Chat Room
DELIMITER $$
CREATE PROCEDURE IF NOT EXISTS sp_get_or_create_chat(
    IN p_initiator_id INT,
    IN p_recipient_secure_code CHAR(32),
    OUT p_chat_id INT,
    OUT p_chat_uuid CHAR(36),
    OUT p_is_new TINYINT
)
BEGIN
    DECLARE v_recipient_id INT;
    DECLARE v_initiator_code CHAR(32);
    DECLARE v_existing_chat_id INT;
    
    -- Get recipient user ID from secure code
    SELECT id, secure_code_128bit INTO v_recipient_id, v_initiator_code
    FROM users 
    WHERE secure_code_128bit = p_recipient_secure_code AND is_active = 1
    LIMIT 1;
    
    IF v_recipient_id IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid recipient secure code';
    END IF;
    
    -- Get initiator secure code
    SELECT secure_code_128bit INTO v_initiator_code
    FROM users 
    WHERE id = p_initiator_id;
    
    -- Check if chat already exists (bidirectional)
    SELECT id INTO v_existing_chat_id
    FROM chat_rooms
    WHERE (
        (initiator_id = p_initiator_id AND recipient_id = v_recipient_id) OR
        (initiator_id = v_recipient_id AND recipient_id = p_initiator_id)
    ) AND is_active = 1
    LIMIT 1;
    
    IF v_existing_chat_id IS NOT NULL THEN
        -- Chat exists
        SET p_chat_id = v_existing_chat_id;
        SELECT chat_uuid INTO p_chat_uuid FROM chat_rooms WHERE id = v_existing_chat_id;
        SET p_is_new = 0;
        
        -- Restore if soft deleted
        UPDATE chat_rooms 
        SET initiator_deleted_at = NULL, recipient_deleted_at = NULL
        WHERE id = v_existing_chat_id;
    ELSE
        -- Create new chat
        SET p_chat_uuid = UUID();
        
        INSERT INTO chat_rooms (
            chat_uuid, initiator_id, initiator_code, 
            recipient_id, recipient_code, is_active
        ) VALUES (
            p_chat_uuid, p_initiator_id, v_initiator_code,
            v_recipient_id, p_recipient_secure_code, 1
        );
        
        SET p_chat_id = LAST_INSERT_ID();
        SET p_is_new = 1;
        
        -- Create participant entries
        INSERT INTO chat_participants (chat_id, user_id, user_secure_code)
        VALUES 
            (p_chat_id, p_initiator_id, v_initiator_code),
            (p_chat_id, v_recipient_id, p_recipient_secure_code);
    END IF;
END$$
DELIMITER ;

-- ====================================
-- Indexes for Performance
-- ====================================

-- Composite indexes for common queries
CREATE INDEX idx_chat_rooms_active_users ON chat_rooms(is_active, initiator_id, recipient_id);
CREATE INDEX idx_messages_chat_time ON messages(chat_id, created_at DESC);
CREATE INDEX idx_messages_receiver_unread ON messages(receiver_id, is_read, created_at);

-- ====================================
-- Sample Data Comments
-- ====================================

/*
USAGE INSTRUCTIONS:

1. User Profile: 
   - Each user has unique secure_code_128bit (32 hex chars)
   - This code is shared to start anonymous chats
   - Example: "b4ba35b01c1d4996970c40b96f262792"

2. Starting a Chat:
   - User A shares their secure_code with User B
   - User B calls start_chat.php with User A's code
   - System fetches User A's public_key from communication_keys
   - Creates chat_room and returns chat_id + public_key

3. Sending Messages:
   - User B encrypts message with User A's public_key
   - Sends to send_message.php with chat_id
   - Message stored as encrypted_content in messages table

4. Receiving/Reading Messages:
   - User A calls get_messages.php with chat_id
   - Receives encrypted messages + sender's public_key_id
   - Decrypts locally using their private_key (from communication_keys)

5. End-to-End Encryption:
   - Server NEVER has decryption capability
   - Only sender and receiver can decrypt messages
   - Uses RSA-2048 asymmetric encryption
   - Message integrity verified with SHA256 hash
*/
