<?php
/**
 * Email Configuration and OTP Sending
 * Uses PHPMailer for sending registration and password reset OTPs
 */

defined('APP_ACCESS') or define('APP_ACCESS', true);

// Include PHPMailer
require_once __DIR__ . '/../phpmailer/PHPMailer.php';
require_once __DIR__ . '/../phpmailer/SMTP.php';
require_once __DIR__ . '/../phpmailer/Exception.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\SMTP;
use PHPMailer\PHPMailer\Exception;

class EmailManager {
    
    // Email configuration - UPDATE THESE WITH YOUR SMTP SETTINGS
    private const SMTP_HOST = 'smtp.hostinger.com';          // e.g., smtp.gmail.com, smtp.office365.com
    private const SMTP_PORT = 587;                        // 587 for TLS, 465 for SSL
    private const SMTP_USERNAME = 'noreply@minetalk.codeestro.com'; // Your email address
    private const SMTP_PASSWORD = 'Cfjx@136';    // Your email password or app-specific password
    private const SMTP_ENCRYPTION = PHPMailer::ENCRYPTION_STARTTLS; // or PHPMailer::ENCRYPTION_SMTPS
    
    private const FROM_EMAIL = 'noreply@minetalk.codeestro.com';
    private const FROM_NAME = 'MineTalk';
    
    private $mailer;
    
    /**
     * Constructor - Initialize PHPMailer
     */
    public function __construct() {
        $this->mailer = new PHPMailer(true);
        $this->configureSMTP();
    }
    
    /**
     * Configure SMTP settings
     */
    private function configureSMTP() {
        try {
            // Server settings
            $this->mailer->isSMTP();
            $this->mailer->Host       = self::SMTP_HOST;
            $this->mailer->SMTPAuth   = true;
            $this->mailer->Username   = self::SMTP_USERNAME;
            $this->mailer->Password   = self::SMTP_PASSWORD;
            $this->mailer->SMTPSecure = self::SMTP_ENCRYPTION;
            $this->mailer->Port       = self::SMTP_PORT;
            
            // Set charset
            $this->mailer->CharSet = 'UTF-8';
            $this->mailer->Encoding = 'base64';
            
            // Sender
            $this->mailer->setFrom(self::FROM_EMAIL, self::FROM_NAME);
            
            // Debug (disable in production)
            // $this->mailer->SMTPDebug = SMTP::DEBUG_OFF;
            
        } catch (Exception $e) {
            error_log("Email Configuration Error: " . $e->getMessage());
        }
    }
    
    /**
     * Send registration OTP email
     */
    public function sendRegistrationOTP($email, $username, $otp) {
        $subject = "Welcome to MineTalk - Verify Your Email";
        
        $body = $this->getRegistrationEmailTemplate($username, $otp);
        
        return $this->sendEmail($email, $subject, $body);
    }
    
    /**
     * Send forgot password OTP email
     */
    public function sendForgotPasswordOTP($email, $username, $otp) {
        $subject = "MineTalk - Password Reset Request";
        
        $body = $this->getForgotPasswordEmailTemplate($username, $otp);
        
        return $this->sendEmail($email, $subject, $body);
    }
    
    /**
     * Send password changed notification
     */
    public function sendPasswordChangedNotification($email, $username) {
        $subject = "MineTalk - Password Changed Successfully";
        
        $body = $this->getPasswordChangedTemplate($username);
        
        return $this->sendEmail($email, $subject, $body);
    }
    
    /**
     * Send welcome email after successful registration
     */
    public function sendWelcomeEmail($email, $username) {
        $subject = "Welcome to MineTalk!";
        
        $body = $this->getWelcomeEmailTemplate($username);
        
        return $this->sendEmail($email, $subject, $body);
    }
    
    /**
     * Send login alert email
     */
    public function sendLoginAlert($email, $username, $deviceInfo, $ipAddress) {
        $subject = "MineTalk - New Login Detected";
        
        $body = $this->getLoginAlertTemplate($username, $deviceInfo, $ipAddress);
        
        return $this->sendEmail($email, $subject, $body);
    }
    
    /**
     * Core email sending function
     */
    private function sendEmail($to, $subject, $body) {
        try {
            // Clear previous recipients
            $this->mailer->clearAddresses();
            $this->mailer->clearAttachments();
            
            // Recipient
            $this->mailer->addAddress($to);
            
            // Content
            $this->mailer->isHTML(true);
            $this->mailer->Subject = $subject;
            $this->mailer->Body    = $body;
            $this->mailer->AltBody = strip_tags($body); // Plain text version
            
            // Send
            $result = $this->mailer->send();
            
            return [
                'success' => true,
                'message' => 'Email sent successfully'
            ];
            
        } catch (Exception $e) {
            error_log("Email Send Error: " . $this->mailer->ErrorInfo);
            
            return [
                'success' => false,
                'message' => 'Failed to send email: ' . $this->mailer->ErrorInfo
            ];
        }
    }
    
    /**
     * Registration Email Template
     */
    private function getRegistrationEmailTemplate($username, $otp) {
        return "
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
                .container { max-width: 600px; margin: 30px auto; background-color: #ffffff; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
                .header { background-color: #4CAF50; color: white; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; }
                .content { padding: 30px; }
                .otp-box { background-color: #f9f9f9; border: 2px dashed #4CAF50; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 10px; margin: 20px 0; border-radius: 5px; }
                .footer { text-align: center; padding: 20px; font-size: 12px; color: #888; }
                .button { display: inline-block; padding: 12px 30px; background-color: #4CAF50; color: white; text-decoration: none; border-radius: 5px; margin-top: 20px; }
            </style>
        </head>
        <body>
            <div class='container'>
                <div class='header'>
                    <h1>Welcome to MineTalk!</h1>
                </div>
                <div class='content'>
                    <h2>Hi {$username},</h2>
                    <p>Thank you for registering with MineTalk. To complete your registration, please verify your email address using the OTP code below:</p>
                    
                    <div class='otp-box'>{$otp}</div>
                    
                    <p><strong>Important:</strong></p>
                    <ul>
                        <li>This OTP is valid for 10 minutes only</li>
                        <li>Do not share this code with anyone</li>
                        <li>If you didn't request this, please ignore this email</li>
                    </ul>
                    
                    <p>After verification, you'll have full access to all MineTalk features.</p>
                </div>
                <div class='footer'>
                    <p>&copy; " . date('Y') . " MineTalk. All rights reserved.</p>
                    <p>This is an automated email, please do not reply.</p>
                </div>
            </div>
        </body>
        </html>
        ";
    }
    
    /**
     * Forgot Password Email Template
     */
    private function getForgotPasswordEmailTemplate($username, $otp) {
        return "
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
                .container { max-width: 600px; margin: 30px auto; background-color: #ffffff; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
                .header { background-color: #FF9800; color: white; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; }
                .content { padding: 30px; }
                .otp-box { background-color: #fff3e0; border: 2px dashed #FF9800; padding: 20px; text-align: center; font-size: 32px; font-weight: bold; letter-spacing: 10px; margin: 20px 0; border-radius: 5px; }
                .footer { text-align: center; padding: 20px; font-size: 12px; color: #888; }
                .warning { background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0; }
            </style>
        </head>
        <body>
            <div class='container'>
                <div class='header'>
                    <h1>Password Reset Request</h1>
                </div>
                <div class='content'>
                    <h2>Hi {$username},</h2>
                    <p>We received a request to reset your MineTalk account password. Use the OTP code below to reset your password:</p>
                    
                    <div class='otp-box'>{$otp}</div>
                    
                    <div class='warning'>
                        <strong>⚠️ Security Alert:</strong><br>
                        If you didn't request a password reset, please ignore this email and ensure your account is secure.
                    </div>
                    
                    <p><strong>Important:</strong></p>
                    <ul>
                        <li>This OTP is valid for 10 minutes only</li>
                        <li>Do not share this code with anyone</li>
                        <li>Contact support if you didn't request this</li>
                    </ul>
                </div>
                <div class='footer'>
                    <p>&copy; " . date('Y') . " MineTalk. All rights reserved.</p>
                    <p>This is an automated email, please do not reply.</p>
                </div>
            </div>
        </body>
        </html>
        ";
    }
    
    /**
     * Password Changed Template
     */
    private function getPasswordChangedTemplate($username) {
        return "
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
                .container { max-width: 600px; margin: 30px auto; background-color: #ffffff; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
                .header { background-color: #2196F3; color: white; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; }
                .content { padding: 30px; }
                .footer { text-align: center; padding: 20px; font-size: 12px; color: #888; }
            </style>
        </head>
        <body>
            <div class='container'>
                <div class='header'>
                    <h1>✓ Password Changed</h1>
                </div>
                <div class='content'>
                    <h2>Hi {$username},</h2>
                    <p>Your MineTalk account password was successfully changed on <strong>" . date('F j, Y, g:i a') . "</strong>.</p>
                    
                    <p>If you made this change, you can safely ignore this email.</p>
                    
                    <p><strong>If you didn't change your password:</strong></p>
                    <ul>
                        <li>Contact our support team immediately</li>
                        <li>Reset your password as soon as possible</li>
                        <li>Check your account for any unauthorized activity</li>
                    </ul>
                </div>
                <div class='footer'>
                    <p>&copy; " . date('Y') . " MineTalk. All rights reserved.</p>
                    <p>This is an automated email, please do not reply.</p>
                </div>
            </div>
        </body>
        </html>
        ";
    }
    
    /**
     * Welcome Email Template
     */
    private function getWelcomeEmailTemplate($username) {
        return "
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
                .container { max-width: 600px; margin: 30px auto; background-color: #ffffff; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
                .header { background-color: #4CAF50; color: white; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; }
                .content { padding: 30px; }
                .footer { text-align: center; padding: 20px; font-size: 12px; color: #888; }
            </style>
        </head>
        <body>
            <div class='container'>
                <div class='header'>
                    <h1>🎉 Welcome to MineTalk!</h1>
                </div>
                <div class='content'>
                    <h2>Hi {$username},</h2>
                    <p>Your account has been successfully verified and activated!</p>
                    
                    <p>You can now enjoy all the features of MineTalk:</p>
                    <ul>
                        <li>Secure messaging</li>
                        <li>End-to-end encryption</li>
                        <li>Multi-device support</li>
                        <li>And much more!</li>
                    </ul>
                    
                    <p>Thank you for joining our community!</p>
                </div>
                <div class='footer'>
                    <p>&copy; " . date('Y') . " MineTalk. All rights reserved.</p>
                </div>
            </div>
        </body>
        </html>
        ";
    }
    
    /**
     * Login Alert Template
     */
    private function getLoginAlertTemplate($username, $deviceInfo, $ipAddress) {
        return "
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; background-color: #f4f4f4; margin: 0; padding: 0; }
                .container { max-width: 600px; margin: 30px auto; background-color: #ffffff; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
                .header { background-color: #2196F3; color: white; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; }
                .content { padding: 30px; }
                .info-box { background-color: #e3f2fd; padding: 15px; border-radius: 5px; margin: 15px 0; }
                .footer { text-align: center; padding: 20px; font-size: 12px; color: #888; }
            </style>
        </head>
        <body>
            <div class='container'>
                <div class='header'>
                    <h1>New Login Detected</h1>
                </div>
                <div class='content'>
                    <h2>Hi {$username},</h2>
                    <p>We detected a new login to your MineTalk account:</p>
                    
                    <div class='info-box'>
                        <strong>Time:</strong> " . date('F j, Y, g:i a') . "<br>
                        <strong>Device:</strong> {$deviceInfo}<br>
                        <strong>IP Address:</strong> {$ipAddress}
                    </div>
                    
                    <p>If this was you, you can safely ignore this email.</p>
                    <p><strong>If this wasn't you:</strong> Please secure your account immediately by changing your password.</p>
                </div>
                <div class='footer'>
                    <p>&copy; " . date('Y') . " MineTalk. All rights reserved.</p>
                </div>
            </div>
        </body>
        </html>
        ";
    }
}

?>
