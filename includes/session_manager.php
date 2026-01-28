<?php
/**
 * Session Manager
 * Handles mobile app session management with tokens
 */

defined('APP_ACCESS') or define('APP_ACCESS', true);

require_once __DIR__ . '/db_config.php';
require_once __DIR__ . '/security.php';

class SessionManager {
    
    private $db;
    private const SESSION_EXPIRY_DAYS = 30; // Sessions expire after 30 days
    
    public function __construct() {
        $this->db = getDB();
    }
    
    /**
     * Create new session for mobile app
     */
    public function createSession($userId, $userUuid, $deviceInfo) {
        try {
            // Generate session token
            $sessionToken = Security::generateSessionToken();
            
            // Calculate expiry time
            $expiresAt = date('Y-m-d H:i:s', strtotime('+' . self::SESSION_EXPIRY_DAYS . ' days'));
            
            // Get client information
            $ipAddress = Security::getClientIP();
            $userAgent = Security::getUserAgent();
            
            // Insert session
            $sql = "INSERT INTO sessions (
                        session_token, user_id, user_uuid, device_id, device_name, 
                        device_os, app_version, fcm_token, ip_address, user_agent, 
                        is_active, expires_at
                    ) VALUES (
                        :session_token, :user_id, :user_uuid, :device_id, :device_name,
                        :device_os, :app_version, :fcm_token, :ip_address, :user_agent,
                        1, :expires_at
                    )";
            
            $params = [
                ':session_token' => $sessionToken,
                ':user_id' => $userId,
                ':user_uuid' => $userUuid,
                ':device_id' => $deviceInfo['device_id'] ?? '',
                ':device_name' => $deviceInfo['device_name'] ?? '',
                ':device_os' => $deviceInfo['device_os'] ?? '',
                ':app_version' => $deviceInfo['app_version'] ?? '',
                ':fcm_token' => $deviceInfo['fcm_token'] ?? null,
                ':ip_address' => $ipAddress,
                ':user_agent' => $userAgent,
                ':expires_at' => $expiresAt
            ];
            
            $sessionId = $this->db->insert($sql, $params);
            
            if ($sessionId) {
                // Update last login time
                $this->updateLastLogin($userId);
                
                // Log successful login
                $this->logActivity($userId, $userUuid, 'login_success', $deviceInfo);
                
                return [
                    'success' => true,
                    'session_token' => $sessionToken,
                    'expires_at' => $expiresAt,
                    'session_id' => $sessionId
                ];
            }
            
            return ['success' => false, 'message' => 'Failed to create session'];
            
        } catch (Exception $e) {
            error_log("Session Creation Error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Session creation failed'];
        }
    }
    
    /**
     * Validate session token
     */
    public function validateSession($sessionToken) {
        try {
            $sql = "SELECT s.*, u.is_active as user_active, u.account_status 
                    FROM sessions s
                    INNER JOIN users u ON s.user_id = u.id
                    WHERE s.session_token = :session_token 
                    AND s.is_active = 1 
                    AND s.expires_at > NOW()";
            
            $session = $this->db->fetchOne($sql, [':session_token' => $sessionToken]);
            
            if ($session) {
                // Check if user is active
                if ($session['user_active'] != 1 || $session['account_status'] != 'active') {
                    return [
                        'valid' => false,
                        'message' => 'User account is not active'
                    ];
                }
                
                // Update last activity
                $this->updateSessionActivity($session['id']);
                
                return [
                    'valid' => true,
                    'session' => $session
                ];
            }
            
            return [
                'valid' => false,
                'message' => 'Invalid or expired session'
            ];
            
        } catch (Exception $e) {
            error_log("Session Validation Error: " . $e->getMessage());
            return ['valid' => false, 'message' => 'Session validation failed'];
        }
    }
    
    /**
     * Refresh session (extend expiry)
     */
    public function refreshSession($sessionToken) {
        try {
            $expiresAt = date('Y-m-d H:i:s', strtotime('+' . self::SESSION_EXPIRY_DAYS . ' days'));
            
            $sql = "UPDATE sessions 
                    SET expires_at = :expires_at, last_activity = NOW()
                    WHERE session_token = :session_token 
                    AND is_active = 1";
            
            $affected = $this->db->modify($sql, [
                ':expires_at' => $expiresAt,
                ':session_token' => $sessionToken
            ]);
            
            return [
                'success' => $affected > 0,
                'expires_at' => $expiresAt
            ];
            
        } catch (Exception $e) {
            error_log("Session Refresh Error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to refresh session'];
        }
    }
    
    /**
     * Terminate session (logout)
     */
    public function terminateSession($sessionToken) {
        try {
            $sql = "UPDATE sessions 
                    SET is_active = 0 
                    WHERE session_token = :session_token";
            
            $affected = $this->db->modify($sql, [':session_token' => $sessionToken]);
            
            // Log logout
            $session = $this->getSessionByToken($sessionToken);
            if ($session) {
                $this->logActivity($session['user_id'], $session['user_uuid'], 'logout', [
                    'device_id' => $session['device_id'],
                    'device_name' => $session['device_name']
                ]);
            }
            
            return ['success' => $affected > 0];
            
        } catch (Exception $e) {
            error_log("Session Termination Error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to terminate session'];
        }
    }
    
    /**
     * Terminate all user sessions
     */
    public function terminateAllUserSessions($userId) {
        try {
            $sql = "UPDATE sessions 
                    SET is_active = 0 
                    WHERE user_id = :user_id";
            
            $affected = $this->db->modify($sql, [':user_id' => $userId]);
            
            return ['success' => true, 'terminated_count' => $affected];
            
        } catch (Exception $e) {
            error_log("Session Termination Error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to terminate sessions'];
        }
    }
    
    /**
     * Get active sessions for a user
     */
    public function getUserActiveSessions($userId) {
        try {
            $sql = "SELECT id, device_name, device_os, ip_address, 
                           created_at, last_activity, expires_at
                    FROM sessions
                    WHERE user_id = :user_id 
                    AND is_active = 1 
                    AND expires_at > NOW()
                    ORDER BY last_activity DESC";
            
            $sessions = $this->db->fetchAll($sql, [':user_id' => $userId]);
            
            return [
                'success' => true,
                'sessions' => $sessions ?: []
            ];
            
        } catch (Exception $e) {
            error_log("Get Sessions Error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to fetch sessions'];
        }
    }
    
    /**
     * Update session activity timestamp
     */
    private function updateSessionActivity($sessionId) {
        $sql = "UPDATE sessions 
                SET last_activity = NOW() 
                WHERE id = :session_id";
        
        $this->db->modify($sql, [':session_id' => $sessionId]);
    }
    
    /**
     * Update user's last login
     */
    private function updateLastLogin($userId) {
        $sql = "UPDATE users 
                SET last_login = NOW(), last_activity = NOW(), failed_login_attempts = 0 
                WHERE id = :user_id";
        
        $this->db->modify($sql, [':user_id' => $userId]);
    }
    
    /**
     * Get session by token
     */
    private function getSessionByToken($sessionToken) {
        $sql = "SELECT * FROM sessions WHERE session_token = :session_token";
        return $this->db->fetchOne($sql, [':session_token' => $sessionToken]);
    }
    
    /**
     * Log user activity
     */
    private function logActivity($userId, $userUuid, $actionType, $deviceInfo = []) {
        try {
            $sql = "INSERT INTO login_logs (
                        user_id, user_uuid, action_type, ip_address, 
                        device_id, device_name, device_os, user_agent
                    ) VALUES (
                        :user_id, :user_uuid, :action_type, :ip_address,
                        :device_id, :device_name, :device_os, :user_agent
                    )";
            
            $params = [
                ':user_id' => $userId,
                ':user_uuid' => $userUuid,
                ':action_type' => $actionType,
                ':ip_address' => Security::getClientIP(),
                ':device_id' => $deviceInfo['device_id'] ?? null,
                ':device_name' => $deviceInfo['device_name'] ?? null,
                ':device_os' => $deviceInfo['device_os'] ?? null,
                ':user_agent' => Security::getUserAgent()
            ];
            
            $this->db->insert($sql, $params);
            
        } catch (Exception $e) {
            error_log("Activity Log Error: " . $e->getMessage());
        }
    }
    
    /**
     * Clean up expired sessions
     */
    public function cleanupExpiredSessions() {
        try {
            $this->db->cleanupExpiredData();
            return ['success' => true];
        } catch (Exception $e) {
            error_log("Cleanup Error: " . $e->getMessage());
            return ['success' => false];
        }
    }
    
    /**
     * Check if device already has active session
     */
    public function hasActiveSession($userId, $deviceId) {
        $sql = "SELECT id, session_token FROM sessions 
                WHERE user_id = :user_id 
                AND device_id = :device_id 
                AND is_active = 1 
                AND expires_at > NOW()";
        
        $session = $this->db->fetchOne($sql, [
            ':user_id' => $userId,
            ':device_id' => $deviceId
        ]);
        
        return $session ? [
            'exists' => true,
            'session_token' => $session['session_token']
        ] : ['exists' => false];
    }
    
    /**
     * Update FCM token for push notifications
     */
    public function updateFCMToken($sessionToken, $fcmToken) {
        try {
            $sql = "UPDATE sessions 
                    SET fcm_token = :fcm_token 
                    WHERE session_token = :session_token";
            
            $affected = $this->db->modify($sql, [
                ':fcm_token' => $fcmToken,
                ':session_token' => $sessionToken
            ]);
            
            return ['success' => $affected > 0];
            
        } catch (Exception $e) {
            error_log("FCM Token Update Error: " . $e->getMessage());
            return ['success' => false];
        }
    }
}

?>
