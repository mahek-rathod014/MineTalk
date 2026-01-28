<?php
/**
 * Send Message API
 * Sends encrypted message in a chat
 * Message is encrypted client-side with recipient's public key
 * Server stores encrypted content and verifies integrity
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
    
    if (empty($input['chat_id'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat ID is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    if (empty($input['encrypted_message'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Encrypted message is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    $sessionToken = Security::sanitizeInput($input['session_token']);
    $chatId = (int)$input['chat_id'];
    $encryptedMessage = $input['encrypted_message']; // Encrypted with receiver's public key
    $senderEncryptedMessage = $input['sender_encrypted_message'] ?? null; // Encrypted with sender's own public key
    $messageType = Security::sanitizeInput($input['message_type'] ?? 'text');
    $contentHash = Security::sanitizeInput($input['content_hash'] ?? ''); // SHA256 hash for integrity
    $senderPublicKeyId = isset($input['sender_public_key_id']) ? (int)$input['sender_public_key_id'] : null;
    $receiverPublicKeyId = isset($input['receiver_public_key_id']) ? (int)$input['receiver_public_key_id'] : null;
    
    // Validate message type
    $validTypes = ['text', 'image', 'file', 'audio', 'video'];
    if (!in_array($messageType, $validTypes)) {
        echo json_encode([
            'success' => false,
            'message' => 'Invalid message type. Allowed: ' . implode(', ', $validTypes)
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
    $senderId = $session['user_id'];
    
    // Get database connection
    $db = getDB();
    
    // Verify chat exists and user is a participant
    $chatSql = "SELECT cr.id, cr.chat_uuid, cr.initiator_id, cr.recipient_id,
                       cr.initiator_deleted_at, cr.recipient_deleted_at
                FROM chat_rooms cr
                WHERE cr.id = ? 
                  AND (cr.initiator_id = ? OR cr.recipient_id = ?)";
    
    $chat = $db->fetchOne($chatSql, [
        $chatId,
        $senderId,
        $senderId
    ]);
    
    if (!$chat) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat not found or you are not a participant'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Check if chat was deleted by sender
    $isSenderInitiator = ($chat['initiator_id'] == $senderId);
    $deletedBySender = $isSenderInitiator ? $chat['initiator_deleted_at'] : $chat['recipient_deleted_at'];
    
    if ($deletedBySender) {
        // Restore chat for sender when they send a new message
        $restoreField = $isSenderInitiator ? 'initiator_deleted_at' : 'recipient_deleted_at';
        $db->modify("UPDATE chat_rooms SET $restoreField = NULL WHERE id = ?", [$chatId]);
    }
    
    // Determine receiver ID
    $receiverId = ($chat['initiator_id'] == $senderId) ? $chat['recipient_id'] : $chat['initiator_id'];
    
    // Get sender's active public key
    $senderKeyQuery = "SELECT id FROM communication_keys 
                       WHERE user_id = ? AND is_active = 1 
                       ORDER BY created_at DESC LIMIT 1";
    $senderKeyResult = $db->fetchOne($senderKeyQuery, [$senderId]);
    $senderPublicKeyId = $senderKeyResult ? (int)$senderKeyResult['id'] : null;
    
    // Get receiver's active public key
    $receiverKeyQuery = "SELECT id FROM communication_keys 
                         WHERE user_id = ? AND is_active = 1 
                         ORDER BY created_at DESC LIMIT 1";
    $receiverKeyResult = $db->fetchOne($receiverKeyQuery, [$receiverId]);
    $receiverPublicKeyId = $receiverKeyResult ? (int)$receiverKeyResult['id'] : null;
    
    // Generate message UUID
    $messageUuid = Security::generateUUID();
    
    // If content hash not provided, calculate it
    if (empty($contentHash)) {
        $contentHash = hash('sha256', $encryptedMessage);
    }
    
    // Insert message
    $messageSql = "INSERT INTO messages (
                       message_uuid, chat_id, sender_id, receiver_id,
                       encrypted_content, sender_encrypted_content, content_hash, message_type,
                       sender_public_key_id, receiver_public_key_id
                   ) VALUES (
                       ?, ?, ?, ?,
                       ?, ?, ?, ?,
                       ?, ?
                   )";
    
    $messageId = $db->insert($messageSql, [
        $messageUuid,
        $chatId,
        $senderId,
        $receiverId,
        $encryptedMessage,
        $senderEncryptedMessage,
        $contentHash,
        $messageType,
        $senderPublicKeyId,
        $receiverPublicKeyId
    ]);
    
    if (!$messageId) {
        echo json_encode([
            'success' => false,
            'message' => 'Failed to send message'
        ]);
        http_response_code(500);
        exit();
    }
    
    // Create delivery record
    $deliverySql = "INSERT INTO message_delivery (message_id, user_id, status) 
                    VALUES (?, ?, 'sent')";
    
    $db->insert($deliverySql, [
        $messageId,
        $receiverId
    ]);
    
    // Update unread count for receiver
    $db->modify("UPDATE chat_participants 
                 SET unread_count = unread_count + 1,
                     last_message_at = NOW()
                 WHERE chat_id = ? AND user_id = ?",
                [$chatId, $receiverId]);
    
    // Update sender's last message time
    $db->modify("UPDATE chat_participants 
                 SET last_message_at = NOW()
                 WHERE chat_id = ? AND user_id = ?",
                [$chatId, $senderId]);
    
    // Get the created message
    $getMessageSql = "SELECT id, message_uuid, created_at, message_type, is_read
                      FROM messages 
                      WHERE id = ?";
    
    $message = $db->fetchOne($getMessageSql, [$messageId]);
    
    // Return success
    echo json_encode([
        'success' => true,
        'message' => 'Message sent successfully',
        'data' => [
            'message' => [
                'id' => (int)$message['id'],
                'uuid' => $message['message_uuid'],
                'chat_id' => $chatId,
                'message_type' => $message['message_type'],
                'sent_at' => $message['created_at'],
                'is_read' => (bool)$message['is_read'],
                'content_hash' => $contentHash
            ]
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Send Message Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to send message',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
