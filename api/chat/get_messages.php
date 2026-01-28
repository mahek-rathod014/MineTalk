<?php
/**
 * Get Messages API
 * Returns paginated encrypted messages for a chat
 * Client must decrypt messages using their private key
 */

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST');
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

// Allow both POST and GET requests
if (!in_array($_SERVER['REQUEST_METHOD'], ['POST', 'GET'])) {
    echo json_encode([
        'success' => false,
        'message' => 'Method not allowed'
    ]);
    http_response_code(405);
    exit();
}

try {
    // Get parameters from request
    $sessionToken = null;
    $chatId = null;
    $page = 1;
    $perPage = 50;
    $beforeMessageId = null;
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $input = json_decode(file_get_contents('php://input'), true);
        $sessionToken = Security::sanitizeInput($input['session_token'] ?? '');
        $chatId = isset($input['chat_id']) ? (int)$input['chat_id'] : null;
        $page = isset($input['page']) ? max(1, (int)$input['page']) : 1;
        $perPage = isset($input['per_page']) ? min(100, max(1, (int)$input['per_page'])) : 50;
        $beforeMessageId = isset($input['before_message_id']) ? (int)$input['before_message_id'] : null;
    } else {
        // GET request
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
            $sessionToken = Security::sanitizeInput($matches[1]);
        } else {
            $sessionToken = Security::sanitizeInput($_GET['session_token'] ?? '');
        }
        $chatId = isset($_GET['chat_id']) ? (int)$_GET['chat_id'] : null;
        $page = isset($_GET['page']) ? max(1, (int)$_GET['page']) : 1;
        $perPage = isset($_GET['per_page']) ? min(100, max(1, (int)$_GET['per_page'])) : 50;
        $beforeMessageId = isset($_GET['before_message_id']) ? (int)$_GET['before_message_id'] : null;
    }
    
    // Validate required fields
    if (empty($sessionToken)) {
        echo json_encode([
            'success' => false,
            'message' => 'Session token is required'
        ]);
        http_response_code(400);
        exit();
    }
    
    if (empty($chatId)) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat ID is required'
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
    $userId = $session['user_id'];
    
    // Get database connection
    $db = getDB();
    
    // Verify user is participant in this chat and get other participant's info
    $chatCheckSql = "SELECT id, initiator_id, recipient_id FROM chat_rooms 
                     WHERE id = ? 
                       AND (initiator_id = ? OR recipient_id = ?)";
    
    $chatExists = $db->fetchOne($chatCheckSql, [
        $chatId,
        $userId,
        $userId
    ]);
    
    if (!$chatExists) {
        echo json_encode([
            'success' => false,
            'message' => 'Chat not found or you are not a participant'
        ]);
        http_response_code(404);
        exit();
    }
    
    // Determine the other participant's user ID
    $otherUserId = ($chatExists['initiator_id'] == $userId) 
        ? $chatExists['recipient_id'] 
        : $chatExists['initiator_id'];
    
    // Get the other participant's active public key
    $recipientKeyQuery = "SELECT public_key FROM communication_keys 
                          WHERE user_id = ? AND status = 'active' 
                          ORDER BY created_at DESC LIMIT 1";
    $recipientKeyResult = $db->fetchOne($recipientKeyQuery, [$otherUserId]);
    $recipientPublicKey = $recipientKeyResult ? $recipientKeyResult['public_key'] : null;
    
    // Build messages query with pagination
    $offset = ($page - 1) * $perPage;
    
    $messagesSql = "SELECT 
                        m.id,
                        m.message_uuid,
                        m.sender_id,
                        m.receiver_id,
                        m.encrypted_content,
                        m.sender_encrypted_content,
                        m.content_hash,
                        m.message_type,
                        m.sender_public_key_id,
                        m.receiver_public_key_id,
                        m.is_read,
                        m.created_at,
                        
                        -- Sender details
                        sender.secure_code_128bit as sender_secure_code,
                        sender.username as sender_username,
                        
                        -- Sender's public key
                        sender_key.public_key as sender_public_key,
                        
                        -- Receiver details
                        receiver.secure_code_128bit as receiver_secure_code,
                        receiver.username as receiver_username,
                        
                        -- Receiver's public key
                        receiver_key.public_key as receiver_public_key,
                        
                        -- Delivery status
                        md.status as delivery_status,
                        md.delivered_at,
                        md.read_at,
                        md.decryption_failed
                        
                    FROM messages m
                    
                    INNER JOIN users sender ON sender.id = m.sender_id
                    INNER JOIN users receiver ON receiver.id = m.receiver_id
                    
                    LEFT JOIN communication_keys sender_key 
                        ON sender_key.id = m.sender_public_key_id
                    LEFT JOIN communication_keys receiver_key 
                        ON receiver_key.id = m.receiver_public_key_id
                        
                    LEFT JOIN message_delivery md 
                        ON md.message_id = m.id AND md.user_id = ?
                    
                    WHERE m.chat_id = ?";
    
    $params = [
        $userId,
        $chatId
    ];
    
    // Add before_message_id filter for cursor-based pagination
    if ($beforeMessageId) {
        $messagesSql .= " AND m.id < ?";
        $params[] = $beforeMessageId;
    }
    
    $messagesSql .= " ORDER BY m.created_at DESC, m.id DESC
                      LIMIT ? OFFSET ?";
    
    $params[] = $perPage;
    $params[] = $offset;
    
    $messages = $db->fetchAll($messagesSql, $params);
    
    // Check if query failed
    if ($messages === false) {
        $errorInfo = $db->errorInfo();
        error_log("Get Messages Query Failed: " . print_r($errorInfo, true));
        error_log("Last Error: " . $db->getLastError());
        
        echo json_encode([
            'success' => false,
            'message' => 'Failed to retrieve messages from database',
            'error_detail' => $db->getLastError(),
            'sql_error' => $errorInfo
        ]);
        http_response_code(500);
        exit();
    }
    
    // Reverse messages to show oldest first
    $messages = array_reverse($messages);
    
    // Format messages for response
    $formattedMessages = [];
    
    foreach ($messages as $msg) {
        $isOwnMessage = ($msg['sender_id'] == $userId);
        
        $formattedMsg = [
            'message' => [
                'id' => (int)$msg['id'],
                'uuid' => $msg['message_uuid'],
                'encrypted_content' => $msg['encrypted_content'],
                'sender_encrypted_content' => $msg['sender_encrypted_content'],
                'content_hash' => $msg['content_hash'],
                'message_type' => $msg['message_type'],
                'is_read' => (bool)$msg['is_read'],
                'is_own_message' => $isOwnMessage,
                'sent_at' => $msg['created_at']
            ],
            'sender' => [
                'user_id' => (int)$msg['sender_id'],
                'secure_code' => $msg['sender_secure_code'],
                'display_name' => substr($msg['sender_secure_code'], 0, 8) . '...',
                'username' => $msg['sender_username']
            ],
            'receiver' => [
                'user_id' => (int)$msg['receiver_id'],
                'secure_code' => $msg['receiver_secure_code'],
                'display_name' => substr($msg['receiver_secure_code'], 0, 8) . '...',
                'username' => $msg['receiver_username']
            ],
            'encryption' => [
                'sender_public_key_id' => $msg['sender_public_key_id'],
                'sender_public_key' => $msg['sender_public_key'],
                'receiver_public_key_id' => $msg['receiver_public_key_id'],
                'receiver_public_key' => $msg['receiver_public_key']
            ],
            'delivery' => [
                'status' => $msg['delivery_status'] ?? 'sent',
                'delivered_at' => $msg['delivered_at'],
                'read_at' => $msg['read_at'],
                'decryption_failed' => (bool)($msg['decryption_failed'] ?? false)
            ]
        ];
        
        $formattedMessages[] = $formattedMsg;
    }
    
    // Get total message count for this chat
    $countSql = "SELECT COUNT(*) as total FROM messages WHERE chat_id = ?";
    $countResult = $db->fetchOne($countSql, [$chatId]);
    $totalMessages = (int)($countResult['total'] ?? 0);
    
    $totalPages = ceil($totalMessages / $perPage);
    $hasMore = $page < $totalPages;
    
    // Update last_seen for this user in chat_participants
    $db->modify("UPDATE chat_participants 
                 SET last_seen_at = NOW() 
                 WHERE chat_id = ? AND user_id = ?",
                [$chatId, $userId]);
    
    // Return success
    echo json_encode([
        'success' => true,
        'message' => 'Messages retrieved successfully',
        'data' => [
            'messages' => $formattedMessages,
            'recipient_public_key' => $recipientPublicKey,
            'pagination' => [
                'current_page' => $page,
                'per_page' => $perPage,
                'total_messages' => $totalMessages,
                'total_pages' => $totalPages,
                'has_more' => $hasMore,
                'next_page' => $hasMore ? $page + 1 : null
            ],
            'info' => [
                'encryption_note' => 'Messages are end-to-end encrypted. Use your private_key to decrypt encrypted_content.',
                'integrity_check' => 'Verify decrypted content hash matches content_hash field to ensure message integrity.'
            ]
        ]
    ]);
    http_response_code(200);
    
} catch (Exception $e) {
    error_log("Get Messages Error: " . $e->getMessage());
    error_log("Stack Trace: " . $e->getTraceAsString());
    
    echo json_encode([
        'success' => false,
        'message' => 'Failed to retrieve messages',
        'error' => $e->getMessage()
    ]);
    http_response_code(500);
}

?>
