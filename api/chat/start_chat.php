<?php
/**
 * Start Anonymous Chat API
 * Initiates or retrieves existing chat using recipient's secure_code_128bit
 * Returns chat details and recipient's public key for message encryption
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

define('APP_ACCESS', true);

require_once __DIR__ . '/../../includes/db_config.php';
require_once __DIR__ . '/../../includes/security.php';
require_once __DIR__ . '/../../includes/session_manager.php';

// Handle OPTIONS request for CORS
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Only allow POST requests
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    echo json_encode([
        'success' => false,
        'message' => 'Method not allowed'
    ]);
    http_response_code(405);
    exit();
}

try {
    // Get JSON input
    $input = json_decode(file_get_contents('php://input'), true);
    
    // Validate required fields
    if (empty($input['session_token'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Session token is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    if (empty($input['recipient_secure_code'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Recipient secure code is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $sessionToken = Security::sanitizeInput($input['session_token']);
    $recipientSecureCode = Security::sanitizeInput($input['recipient_secure_code']);
    
    // Validate secure code format (32 hex characters)
    if (!preg_match('/^[a-f0-9]{32}$/i', $recipientSecureCode)) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid secure code format. Must be 32 hexadecimal characters.'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Initialize session manager
    $sessionManager = new SessionManager();
    
    // Validate session
    $validation = $sessionManager->validateSession($sessionToken);
    
    if (!$validation['valid']) {
        echo json_encode([
            'success' => false,
            'message' => $validation['message'],
            'requires_login' => true
        ]);
        http_response_code(401);
        exit();
    }
    
    $session = $validation['session'];
    
    // Get initiator (current user) data
    $db = getDB();
    $sql = "SELECT id, uuid, secure_code_128bit, username 
            FROM users 
            WHERE id = ? AND is_active = 1";
    
    $initiator = $db->fetchOne($sql, [$session['user_id']]);
    
    if (!$initiator) {
        echo json_encode([
            'success' => false,
            'message' => 'User not found'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Check if user is trying to chat with themselves
    if (strtolower($initiator['secure_code_128bit']) === strtolower($recipientSecureCode)) {
        echo json_encode([
            'success' => false,
            'message' => 'Cannot start chat with yourself'
        ]);
        http_response_code(400);
        exit();
    }
    
    // Get recipient data using secure_code_128bit
    $recipientSql = "SELECT id, uuid, secure_code_128bit, username 
                     FROM users 
                     WHERE secure_code_128bit = ? AND is_active = 1";
    
    $recipient = $db->fetchOne($recipientSql, [$recipientSecureCode]);
    
    if (!$recipient) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid secure code. Recipient not found.'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Get recipient's active public key (most recent)
    $keysSql = "SELECT id as key_id, public_key, device_id, device_name 
                FROM communication_keys 
                WHERE user_id = ? AND is_active = 1
                ORDER BY created_at DESC
                LIMIT 1";
    
    $recipientKey = $db->fetchOne($keysSql, [$recipient['id']]);
    
    if (!$recipientKey) {
        // Try to generate keys for the recipient if they don't have any
        // This handles cases where user registered but hasn't logged in with proper device_id
        try {
            error_log("Generating RSA keys for recipient user_id: " . $recipient['id']);
            
            $rsaKeys = Security::generateRSAKeyPair();
            
            if (!$rsaKeys || !isset($rsaKeys['public_key']) || !isset($rsaKeys['private_key'])) {
                throw new Exception('Failed to generate RSA key pair');
            }
            
            $symmetricKey = Security::generateEncryptionKey(32);
            
            // Get recipient's encryption key
            $recipientDataSql = "SELECT encryption_key FROM users WHERE id = ?";
            $recipientData = $db->fetchOne($recipientDataSql, [$recipient['id']]);
            
            if (!$recipientData || empty($recipientData['encryption_key'])) {
                error_log("Recipient encryption_key not found for user_id: " . $recipient['id']);
                echo json_encode([
                    'success' => false,
                    'message' => 'Recipient encryption key not found. User needs to complete registration.'
                ]);
                http_response_code(400);
                exit();
            }
            
            // Encrypt the private key
            $encryptedPrivateKey = Security::encrypt($rsaKeys['private_key'], $recipientData['encryption_key']);
            
            if (!$encryptedPrivateKey) {
                throw new Exception('Failed to encrypt private key');
            }
            
            // Check if auto-generated key already exists
            $deviceIdForRecipient = 'auto_generated_' . $recipient['uuid'];
            $existingKeySql = "SELECT id, public_key FROM communication_keys 
                               WHERE user_id = ? AND device_id = ? 
                               AND is_active = 1 LIMIT 1";
            $existingKey = $db->fetchOne($existingKeySql, [
                $recipient['id'],
                $deviceIdForRecipient
            ]);
            
            if ($existingKey) {
                // Key already exists, use it
                $keyId = $existingKey['id'];
                $publicKeyToUse = $existingKey['public_key'];
                error_log("Using existing auto-generated key. Key ID: " . $keyId);
            } else {
                // Create new key pair for recipient
                $insertKeysSql = "INSERT INTO communication_keys (
                                    user_id, user_uuid, device_id, public_key, 
                                    private_key_encrypted, symmetric_key, is_active
                                  ) VALUES (
                                    ?, ?, ?, ?,
                                    ?, ?, 1
                                  )";
                
                $keyId = $db->insert($insertKeysSql, [
                    $recipient['id'],
                    $recipient['uuid'],
                    $deviceIdForRecipient,
                    $rsaKeys['public_key'],
                    $encryptedPrivateKey,
                    $symmetricKey
                ]);
                
                if (!$keyId) {
                    throw new Exception('Database insert failed for communication_keys');
                }
                
                $publicKeyToUse = $rsaKeys['public_key'];
                error_log("Successfully generated new keys for recipient. Key ID: " . $keyId);
            }
            
            // Set the generated key as the recipient key
            $recipientKey = [
                'key_id' => $keyId,
                'public_key' => $publicKeyToUse,
                'device_id' => $deviceIdForRecipient,
                'device_name' => 'Auto-generated'
            ];
            
        } catch (Exception $e) {
            error_log("Error generating keys for recipient: " . $e->getMessage());
            error_log("Stack trace: " . $e->getTraceAsString());
            
            echo json_encode([
                'success' => false,
                'message' => 'Failed to generate encryption keys for recipient',
                'error_detail' => $e->getMessage()
            ]);
            http_response_code(500);
            exit();
        }
    }
    
    // Create or retrieve chat room (handles bidirectional lookup)
    try {
        error_log("Attempting to create/get chat. Initiator ID: " . $initiator['id'] . ", Recipient ID: " . $recipient['id']);
        error_log("Initiator code: " . $initiator['secure_code_128bit'] . ", Recipient code: " . $recipient['secure_code_128bit']);
        
        // Check if chat already exists (bidirectional)
        $existingChatSql = "SELECT id, chat_uuid FROM chat_rooms 
                            WHERE (
                                (initiator_id = ? AND recipient_id = ?) OR
                                (initiator_id = ? AND recipient_id = ?)
                            ) 
                            LIMIT 1";
        
        $existingChat = $db->fetchOne($existingChatSql, [
            $initiator['id'],
            $recipient['id'],
            $recipient['id'],
            $initiator['id']
        ]);
        
        error_log("Existing chat query result: " . json_encode($existingChat));
        
        if ($existingChat && $existingChat['id']) {
            // Chat exists
            $chatId = $existingChat['id'];
            $chatUuid = $existingChat['chat_uuid'];
            $isNewChat = false;
            
            error_log("Found existing chat ID: " . $chatId);
            
            // Restore if soft deleted (set both to NULL)
            $db->modify(
                "UPDATE chat_rooms SET initiator_deleted_at = NULL, recipient_deleted_at = NULL, is_active = 1 WHERE id = ?",
                [$chatId]
            );
        } else {
            // Create new chat
            $chatUuid = Security::generateUUID();
            
            error_log("Creating new chat with UUID: " . $chatUuid);
            
            $insertChatSql = "INSERT INTO chat_rooms (
                                chat_uuid, initiator_id, initiator_code, 
                                recipient_id, recipient_code, is_active
                              ) VALUES (
                                ?, ?, ?,
                                ?, ?, 1
                              )";
            
            $chatId = $db->insert($insertChatSql, [
                $chatUuid,
                $initiator['id'],
                $initiator['secure_code_128bit'],
                $recipient['id'],
                $recipient['secure_code_128bit']
            ]);
            
            if (!$chatId) {
                $errorInfo = $db->errorInfo();
                error_log("Database INSERT error: " . json_encode($errorInfo));
                throw new Exception('Failed to insert chat_room record. DB Error: ' . ($errorInfo[2] ?? 'Unknown error'));
            }
            
            $isNewChat = true;
            
            error_log("Created new chat ID: " . $chatId);
            
            // Create participant entries
            $insertParticipantSql = "INSERT INTO chat_participants (chat_id, user_id, user_secure_code) 
                                     VALUES (?, ?, ?)";
            
            // Add initiator
            $db->insert($insertParticipantSql, [
                $chatId,
                $initiator['id'],
                $initiator['secure_code_128bit']
            ]);
            
            // Add recipient
            $db->insert($insertParticipantSql, [
                $chatId,
                $recipient['id'],
                $recipient['secure_code_128bit']
            ]);
            
            error_log("Created participant records for both users");
        }
        
        error_log("Chat created/retrieved successfully. Chat ID: " . $chatId . ", UUID: " . $chatUuid);
        
    } catch (Exception $e) {
        error_log("Error creating/retrieving chat: " . $e->getMessage());
        error_log("Stack trace: " . $e->getTraceAsString());
        
        echo json_encode([
            'success' => false,
            'message' => 'Failed to create or retrieve chat',
            'error_detail' => $e->getMessage(),
            'hint' => 'Make sure database/chat_schema.sql has been executed in your database'
        ]);
        http_response_code(500);
        exit();
    }
    
    // Ensure both users have participant records (in case chat existed but participants were missing)
    $participantsToCheck = [
        [$initiator['id'], $initiator['secure_code_128bit']],
        [$recipient['id'], $recipient['secure_code_128bit']]
    ];
    
    foreach ($participantsToCheck as list($userId, $secureCode)) {
        $checkParticipant = $db->fetchOne(
            "SELECT id FROM chat_participants WHERE chat_id = :chat_id AND user_id = :user_id",
            [':chat_id' => $chatId, ':user_id' => $userId]
        );
        
        if (!$checkParticipant) {
            $db->insert(
                "INSERT INTO chat_participants (chat_id, user_id, user_secure_code, joined_at) 
                 VALUES (:chat_id, :user_id, :secure_code, NOW())",
                [':chat_id' => $chatId, ':user_id' => $userId, ':secure_code' => $secureCode]
            );
        }
    }
    
    // Get chat details with participant info
    $chatDetailsSql = "SELECT cr.id, cr.chat_uuid, cr.created_at,
                              (SELECT COUNT(*) FROM messages WHERE chat_id = cr.id) as message_count,
                              (SELECT COUNT(*) FROM messages WHERE chat_id = cr.id AND sender_id != :user_id AND is_read = 0) as unread_count
                       FROM chat_rooms cr
                       WHERE cr.id = :chat_id";
    
    $chatDetails = $db->fetchOne($chatDetailsSql, [
        ':chat_id' => $chatId,
        ':user_id' => $initiator['id']
    ]);
    
    // Return success with chat details
    echo json_encode([
        'success' => true,
        'message' => $isNewChat ? 'New chat created successfully' : 'Existing chat retrieved',
        'data' => [
            'chat' => [
                'id' => (int)$chatDetails['id'],
                'uuid' => $chatDetails['chat_uuid'],
                'is_new' => $isNewChat,
                'created_at' => $chatDetails['created_at'],
                'message_count' => (int)$chatDetails['message_count'],
                'unread_count' => (int)$chatDetails['unread_count']
            ],
            'participant' => [
                'user_id' => $recipient['id'],
                'uuid' => $recipient['uuid'],
                'secure_code' => $recipient['secure_code_128bit'],
                'display_name' => substr($recipient['secure_code_128bit'], 0, 8) . '...',
                'username' => $recipient['username'] // Optional: may remove for anonymity
            ],
            'encryption' => [
                'public_key_id' => $recipientKey['key_id'],
                'public_key' => $recipientKey['public_key'],
                'device_id' => $recipientKey['device_id'],
                'device_name' => $recipientKey['device_name'],
                'info' => 'Use this public key to encrypt messages for the recipient'
            ]
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Start Chat Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to start chat',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
