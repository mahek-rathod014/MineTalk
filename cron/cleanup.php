<?php
/**
 * Cleanup Cron Job
 * Runs periodically to clean up expired data
 * 
 * Add to crontab:
 * 0 2 * * * php /path/to/MindTalk/cron/cleanup.php
 */

// Prevent direct web access
if (php_sapi_name() !== 'cli') {
    die('This script can only be run from command line');
}

define('APP_ACCESS', true);

require_once __DIR__ . '/../includes/db_config.php';
require_once __DIR__ . '/../includes/config.php';

echo "=== MindTalk Cleanup Script ===\n";
echo "Started at: " . date('Y-m-d H:i:s') . "\n\n";

try {
    $db = getDB();
    
    // 1. Clean expired sessions
    echo "Cleaning expired sessions...\n";
    $deletedSessions = $db->modify("DELETE FROM sessions WHERE expires_at < NOW()");
    echo "Deleted {$deletedSessions} expired sessions\n\n";
    
    // 2. Clean expired OTP codes
    echo "Cleaning expired OTP codes...\n";
    $deletedOtps = $db->modify("DELETE FROM otp_codes WHERE expires_at < NOW()");
    echo "Deleted {$deletedOtps} expired OTP codes\n\n";
    
    // 3. Clean expired password reset tokens
    echo "Cleaning expired password reset tokens...\n";
    $deletedTokens = $db->modify("DELETE FROM password_reset_tokens WHERE expires_at < NOW()");
    echo "Deleted {$deletedTokens} expired reset tokens\n\n";
    
    // 4. Clean old login logs (older than 90 days)
    echo "Cleaning old login logs (>90 days)...\n";
    $deletedLogs = $db->modify("DELETE FROM login_logs WHERE created_at < DATE_SUB(NOW(), INTERVAL 90 DAY)");
    echo "Deleted {$deletedLogs} old login logs\n\n";
    
    // 5. Clean old API logs (older than 30 days)
    echo "Cleaning old API logs (>30 days)...\n";
    $deletedApiLogs = $db->modify("DELETE FROM api_logs WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)");
    echo "Deleted {$deletedApiLogs} old API logs\n\n";
    
    // 6. Reset lockouts that have expired
    echo "Resetting expired account lockouts...\n";
    $resetLockouts = $db->modify(
        "UPDATE users SET lockout_until = NULL, failed_login_attempts = 0 
         WHERE lockout_until IS NOT NULL AND lockout_until < NOW()"
    );
    echo "Reset {$resetLockouts} account lockouts\n\n";
    
    // 7. Deactivate expired communication keys (if using key rotation)
    echo "Deactivating expired communication keys...\n";
    $deactivatedKeys = $db->modify(
        "UPDATE communication_keys SET is_active = 0 
         WHERE expires_at IS NOT NULL AND expires_at < NOW()"
    );
    echo "Deactivated {$deactivatedKeys} expired keys\n\n";
    
    // 8. Clean rate limit files
    echo "Cleaning rate limit cache files...\n";
    $tempDir = sys_get_temp_dir();
    $rateFiles = glob($tempDir . '/rate_limit_*.json');
    $cleanedFiles = 0;
    
    foreach ($rateFiles as $file) {
        // Delete files older than 24 hours
        if (filemtime($file) < time() - 86400) {
            if (unlink($file)) {
                $cleanedFiles++;
            }
        }
    }
    echo "Cleaned {$cleanedFiles} rate limit files\n\n";
    
    // Summary
    echo "=== Cleanup Summary ===\n";
    echo "Sessions deleted: {$deletedSessions}\n";
    echo "OTP codes deleted: {$deletedOtps}\n";
    echo "Reset tokens deleted: {$deletedTokens}\n";
    echo "Login logs deleted: {$deletedLogs}\n";
    echo "API logs deleted: {$deletedApiLogs}\n";
    echo "Lockouts reset: {$resetLockouts}\n";
    echo "Keys deactivated: {$deactivatedKeys}\n";
    echo "Cache files cleaned: {$cleanedFiles}\n\n";
    
    echo "Completed at: " . date('Y-m-d H:i:s') . "\n";
    echo "Status: SUCCESS\n";
    
    // Log to file
    $logFile = __DIR__ . '/../logs/cleanup.log';
    $logDir = dirname($logFile);
    
    if (!is_dir($logDir)) {
        mkdir($logDir, 0755, true);
    }
    
    $logMessage = sprintf(
        "[%s] Cleanup completed - Sessions: %d, OTPs: %d, Tokens: %d, Logs: %d, API Logs: %d\n",
        date('Y-m-d H:i:s'),
        $deletedSessions,
        $deletedOtps,
        $deletedTokens,
        $deletedLogs,
        $deletedApiLogs
    );
    
    file_put_contents($logFile, $logMessage, FILE_APPEND);
    
    exit(0);
    
} catch (Exception $e) {
    echo "ERROR: " . $e->getMessage() . "\n";
    echo "Completed at: " . date('Y-m-d H:i:s') . "\n";
    echo "Status: FAILED\n";
    
    // Log error
    $logFile = __DIR__ . '/../logs/cleanup.log';
    $logMessage = sprintf(
        "[%s] Cleanup FAILED - Error: %s\n",
        date('Y-m-d H:i:s'),
        $e->getMessage()
    );
    
    file_put_contents($logFile, $logMessage, FILE_APPEND);
    
    exit(1);
}

?>
