<?php
/**
 * Database Configuration
 * Secure database connection for MindTalk Application
 */

// Prevent direct access
defined('APP_ACCESS') or define('APP_ACCESS', true);

class Database {
    // Database credentials - UPDATE THESE FOR PRODUCTION
    private const DB_HOST = 'localhost';
    private const DB_NAME = 'u848298970_minetalk';  // Production database name
    private const DB_USER = 'u848298970_minetalk';  // Update with your production username
    private const DB_PASS = '';                      // Update with your production password
    private const DB_CHARSET = 'utf8mb4';
    
    private static $instance = null;
    private $connection = null;
    private $last_error = null;
    
    /**
     * Private constructor - Singleton pattern
     */
    private function __construct() {
        $this->connect();
    }
    
    /**
     * Get singleton instance
     */
    public static function getInstance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    /**
     * Establish database connection
     */
    private function connect() {
        try {
            $dsn = "mysql:host=" . self::DB_HOST . ";dbname=" . self::DB_NAME . ";charset=" . self::DB_CHARSET;
            
            $options = [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_PERSISTENT         => false,
                PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES " . self::DB_CHARSET
            ];
            
            $this->connection = new PDO($dsn, self::DB_USER, self::DB_PASS, $options);
            
            // Set MySQL timezone to match PHP timezone (Asia/Kolkata)
            $this->connection->exec("SET time_zone = '+05:30'");
            
        } catch (PDOException $e) {
            $this->last_error = $e->getMessage();
            error_log("Database Connection Error: " . $e->getMessage());
            
            // In production, don't expose actual error
            if (defined('DEBUG_MODE') && DEBUG_MODE) {
                die("Database connection failed: " . $e->getMessage());
            } else {
                die("Database connection failed. Please contact administrator.");
            }
        }
    }
    
    /**
     * Get PDO connection
     */
    public function getConnection() {
        return $this->connection;
    }
    
    /**
     * Execute a prepared statement
     */
    public function execute($sql, $params = []) {
        try {
            $stmt = $this->connection->prepare($sql);
            $stmt->execute($params);
            return $stmt;
        } catch (PDOException $e) {
            $this->last_error = $e->getMessage();
            error_log("Query Error: " . $e->getMessage() . " | SQL: " . $sql);
            return false;
        }
    }
    
    /**
     * Fetch single row
     */
    public function fetchOne($sql, $params = []) {
        $stmt = $this->execute($sql, $params);
        return $stmt ? $stmt->fetch() : false;
    }
    
    /**
     * Fetch all rows
     */
    public function fetchAll($sql, $params = []) {
        $stmt = $this->execute($sql, $params);
        return $stmt ? $stmt->fetchAll() : false;
    }
    
    /**
     * Insert data and return last insert ID
     */
    public function insert($sql, $params = []) {
        $stmt = $this->execute($sql, $params);
        if ($stmt) {
            return $this->connection->lastInsertId();
        }
        return false;
    }
    
    /**
     * Update/Delete and return affected rows
     */
    public function modify($sql, $params = []) {
        $stmt = $this->execute($sql, $params);
        return $stmt ? $stmt->rowCount() : 0;
    }
    
    /**
     * Begin transaction
     */
    public function beginTransaction() {
        return $this->connection->beginTransaction();
    }
    
    /**
     * Commit transaction
     */
    public function commit() {
        return $this->connection->commit();
    }
    
    /**
     * Rollback transaction
     */
    public function rollback() {
        return $this->connection->rollBack();
    }
    
    /**
     * Get last error
     */
    public function getLastError() {
        return $this->last_error;
    }
    
    /**
     * Get PDO error info
     */
    public function errorInfo() {
        return $this->connection ? $this->connection->errorInfo() : ['', '', 'No connection'];
    }
    
    /**
     * Check if connection is alive
     */
    public function isConnected() {
        try {
            $this->connection->query('SELECT 1');
            return true;
        } catch (PDOException $e) {
            return false;
        }
    }
    
    /**
     * Cleanup expired data
     */
    public function cleanupExpiredData() {
        try {
            $this->connection->query('CALL cleanup_expired_sessions()');
            return true;
        } catch (PDOException $e) {
            error_log("Cleanup Error: " . $e->getMessage());
            return false;
        }
    }
    
    /**
     * Prevent cloning
     */
    private function __clone() {}
    
    /**
     * Prevent unserialization
     */
    public function __wakeup() {
        throw new Exception("Cannot unserialize singleton");
    }
    
    /**
     * Close connection on destruct
     */
    public function __destruct() {
        $this->connection = null;
    }
}

// Helper function for easy access
function getDB() {
    return Database::getInstance();
}

?>
