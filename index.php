<?php
error_reporting(E_ALL);
ini_set('display_errors', 1);
session_start();

// Security Headers
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: strict-origin-when-cross-origin");

// Database configuration
$servername = "localhost";
$username = "root";
$password = "";
$dbname = "akaripic";

// Create connection with error handling
try {
    $conn = new mysqli($servername, $username, $password, $dbname, 3307);
    
    if ($conn->connect_error) {
        throw new Exception("Database connection failed: " . $conn->connect_error);
    }
    
    $conn->set_charset("utf8mb4");
    
} catch (Exception $e) {
    error_log($e->getMessage());
    die("System maintenance in progress. Please try again later.");
}

// Create necessary tables if they don't exist
$createTables = [
    "CREATE TABLE IF NOT EXISTS signup (
        id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(255) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL,
        confirm_password VARCHAR(255) NOT NULL,
        date_created DATETIME DEFAULT CURRENT_TIMESTAMP
    )",
    
    // FIX: login table now includes all columns used by brute-force check and login handler
    "CREATE TABLE IF NOT EXISTS login (
        id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(255) NOT NULL,
        attempt_time DATETIME DEFAULT CURRENT_TIMESTAMP,
        status ENUM('success','failed') DEFAULT 'failed',
        failed_attempts INT DEFAULT 0,
        is_locked TINYINT(1) DEFAULT 0,
        unlock_time DATETIME NULL,
        ip_address VARCHAR(45),
        user_agent TEXT,
        login_time DATETIME DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_email_time (email, attempt_time)
    )",
    
    "CREATE TABLE IF NOT EXISTS trending_categories (
        id INT AUTO_INCREMENT PRIMARY KEY,
        category_name VARCHAR(100) NOT NULL,
        search_count INT DEFAULT 1,
        last_updated DATETIME DEFAULT CURRENT_TIMESTAMP,
        is_active BOOLEAN DEFAULT TRUE,
        UNIQUE KEY unique_category (category_name)
    )",
    
    "CREATE TABLE IF NOT EXISTS search_history (
        id INT AUTO_INCREMENT PRIMARY KEY,
        keyword VARCHAR(100) NOT NULL,
        search_count INT DEFAULT 1,
        last_searched DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY unique_keyword (keyword)
    )",
    
    "CREATE TABLE IF NOT EXISTS user_usage_time (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        session_start DATETIME NOT NULL,
        session_end DATETIME NULL,
        total_seconds INT DEFAULT 0,
        date DATE NOT NULL,
        FOREIGN KEY (user_id) REFERENCES signup(id) ON DELETE CASCADE,
        INDEX idx_user_date (user_id, date)
    )",
    
    "CREATE TABLE IF NOT EXISTS user_search_history (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        keyword VARCHAR(100) NOT NULL,
        search_count INT DEFAULT 1,
        last_searched DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES signup(id) ON DELETE CASCADE,
        INDEX idx_user_keyword (user_id, keyword)
    )",
    
    "CREATE TABLE IF NOT EXISTS user_sessions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        login_time DATETIME DEFAULT CURRENT_TIMESTAMP,
        logout_time DATETIME NULL,
        ip_address VARCHAR(45),
        user_agent TEXT,
        FOREIGN KEY (user_id) REFERENCES signup(id) ON DELETE CASCADE,
        INDEX idx_user_login (user_id, login_time)
    )",
    
    "CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id INT AUTO_INCREMENT PRIMARY KEY,
        email VARCHAR(255) NOT NULL,
        token VARCHAR(100) NOT NULL,
        otp_code VARCHAR(10) NOT NULL,
        expires_at DATETIME NOT NULL,
        used BOOLEAN DEFAULT FALSE,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_email_token (email, token),
        INDEX idx_expires (expires_at)
    )",

    "CREATE TABLE IF NOT EXISTS api_cache (
        id INT AUTO_INCREMENT PRIMARY KEY,
        cache_key VARCHAR(100) NOT NULL UNIQUE,
        category_data TEXT,
        last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
    )",
];

foreach ($createTables as $sql) {
    if (!$conn->query($sql)) {
        error_log("Error creating table: " . $conn->error);
    }
}

// FIX: Add missing columns to existing login table if they don't exist
$loginColumnsToAdd = [
    "attempt_time"    => "ALTER TABLE login ADD COLUMN attempt_time DATETIME DEFAULT CURRENT_TIMESTAMP",
    "status"          => "ALTER TABLE login ADD COLUMN status ENUM('success','failed') DEFAULT 'failed'",
    "failed_attempts" => "ALTER TABLE login ADD COLUMN failed_attempts INT DEFAULT 0",
    "is_locked"       => "ALTER TABLE login ADD COLUMN is_locked TINYINT(1) DEFAULT 0",
    "unlock_time"     => "ALTER TABLE login ADD COLUMN unlock_time DATETIME NULL",
    "ip_address"      => "ALTER TABLE login ADD COLUMN ip_address VARCHAR(45)",
    "user_agent"      => "ALTER TABLE login ADD COLUMN user_agent TEXT",
];
foreach ($loginColumnsToAdd as $col => $alterSql) {
    $check = $conn->query("SHOW COLUMNS FROM login LIKE '$col'");
    if ($check && $check->num_rows === 0) {
        $conn->query($alterSql);
    }
}

// Security: Check if user is logged in
$isLoggedIn = isset($_SESSION['user_id']) && isset($_SESSION['last_activity']) && 
              (time() - $_SESSION['last_activity'] < 1800);

if ($isLoggedIn) {
    $_SESSION['last_activity'] = time();
}

$username = $isLoggedIn ? $_SESSION['username'] : '';

// Remove username column from signup table if it exists
$checkColumn = $conn->query("SHOW COLUMNS FROM signup LIKE 'username'");
if ($checkColumn && $checkColumn->num_rows > 0) {
    $conn->query("ALTER TABLE signup DROP COLUMN username");
}

// Enhanced security functions
function sanitize_input($data, $conn) {
    $data = trim($data);
    $data = stripslashes($data);
    $data = htmlspecialchars($data, ENT_QUOTES, 'UTF-8');
    return $conn->real_escape_string($data);
}

function validate_email($email) {
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return false;
    }
    return preg_match('/@gmail\.com$/', $email);
}

// FIX: brute-force check now uses correct column names matching the login table
function check_brute_force($email, $conn) {
    $valid_time = time() - (30 * 60);

    $stmt = $conn->prepare("
        SELECT COUNT(*) AS attempts 
        FROM login 
        WHERE email = ? 
        AND attempt_time > FROM_UNIXTIME(?) 
        AND status = 'failed'
    ");
    if (!$stmt) return false; // graceful fallback if column missing
    $stmt->bind_param("si", $email, $valid_time);
    $stmt->execute();
    $result = $stmt->get_result()->fetch_assoc();

    return ($result['attempts'] ?? 0) >= 10;
}

// Generate CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function generateOTP($length = 6) {
    $characters = '0123456789';
    $otp = '';
    for ($i = 0; $i < $length; $i++) {
        $otp .= $characters[rand(0, strlen($characters) - 1)];
    }
    return $otp;
}

function sendOTP($email, $otp) {
    error_log("OTP for $email: $otp");
    sleep(1);
    return true;
}

function createPasswordResetToken($email, $conn) {
    $cleanup = $conn->prepare("DELETE FROM password_reset_tokens WHERE expires_at < NOW() OR used = TRUE");
    $cleanup->execute();
    
    $token = bin2hex(random_bytes(32));
    $otp = generateOTP();
    $expires = date('Y-m-d H:i:s', time() + 1800);
    
    $stmt = $conn->prepare("INSERT INTO password_reset_tokens (email, token, otp_code, expires_at) VALUES (?, ?, ?, ?)");
    $stmt->bind_param("ssss", $email, $token, $otp, $expires);
    
    if ($stmt->execute()) {
        if (sendOTP($email, $otp)) {
            return ['success' => true, 'token' => $token, 'otp' => $otp];
        }
    }
    return ['success' => false];
}

function verifyOTP($email, $otp, $token, $conn) {
    $stmt = $conn->prepare("SELECT id, expires_at FROM password_reset_tokens WHERE email = ? AND otp_code = ? AND token = ? AND used = FALSE AND expires_at > NOW()");
    $stmt->bind_param("sss", $email, $otp, $token);
    $stmt->execute();
    $result = $stmt->get_result();
    
    if ($result->num_rows > 0) {
        $row = $result->fetch_assoc();
        $update = $conn->prepare("UPDATE password_reset_tokens SET used = TRUE WHERE id = ?");
        $update->bind_param("i", $row['id']);
        $update->execute();
        return true;
    }
    return false;
}

function changePassword($user_id, $current_password, $new_password, $conn) {
    $stmt = $conn->prepare("SELECT password FROM signup WHERE id = ?");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    
    if ($result->num_rows > 0) {
        $user = $result->fetch_assoc();
        if (password_verify($current_password, $user['password'])) {
            $hashed_password = password_hash($new_password, PASSWORD_DEFAULT);
            $update_stmt = $conn->prepare("UPDATE signup SET password = ?, confirm_password = ? WHERE id = ?");
            $update_stmt->bind_param("ssi", $hashed_password, $hashed_password, $user_id);
            if ($update_stmt->execute()) {
                return ['success' => true, 'message' => 'Password changed successfully!'];
            } else {
                return ['success' => false, 'message' => 'Error updating password.'];
            }
        } else {
            return ['success' => false, 'message' => 'Current password is incorrect.'];
        }
    }
    return ['success' => false, 'message' => 'User not found.'];
}

function getAvailableCategories() {
    return [
        'neko', 'husbando', 'kitsune', 'waifu',
        'shinobu', 'megumin', 'uniform', 'maid',
        'marin', 'selfies', 'wave', 'wink',
        'tea', 'bonk', 'punch', 'poke',
        'bully', 'pat', 'kiss', 'kick',
        'happy', 'hold', 'hug', 'cuddle',
        'cry', 'smug', 'blush', 'sleep',
        'highfive', 'handhold', 'bite', 'glomp',
        'slap', 'kill', 'run', 'facepalm', 
        'confused', 'bow', 'tease', 'feed',
        'angry', 'baka', 'bleh', 'blowkiss',
        'bored', 'carry', 'clap', 'dance',
        'handshake', 'laugh', 'lick', 'love',
        'nom', 'nope', 'nyah', 'peck',
        'salute', 'shoot', 'shocked', 'shrug',
        'sip', 'stare', 'tableflip', 'teehee',
        'think', 'thumbsup', 'tickle', 'wag',
        'yawn', 'yeet'
    ];
}

function getDynamicCategories($conn) {
    $cache_stmt = $conn->prepare("SELECT category_data, last_updated FROM api_cache WHERE cache_key = 'nekos_categories'");
    if ($cache_stmt) {
        $cache_stmt->execute();
        $cache_result = $cache_stmt->get_result();
        if ($cache_result->num_rows > 0) {
            $cache = $cache_result->fetch_assoc();
            $last_updated = strtotime($cache['last_updated']);
            if (time() - $last_updated < 86400) {
                $cached_data = json_decode($cache['category_data'], true);
                if (is_array($cached_data) && count($cached_data) > 0) {
                    return $cached_data;
                }
            }
        }
    }
    
    $ch = curl_init('https://nekos.best/api/v2/endpoints');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_USERAGENT, 'AnimeGIF/1.0 (http://localhost/Animepng)');
    curl_setopt($ch, CURLOPT_TIMEOUT, 10);
    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    
    if ($response && $http_code === 200) {
        $data = json_decode($response, true);
        if (is_array($data)) {
            $categories = [];
            foreach ($data as $category => $info) {
                if (isset($info['format']) && $info['format'] === 'gif') {
                    $categories[] = $category;
                }
            }
            if (count($categories) > 0) {
                $categories_json = json_encode($categories);
                if ($cache_stmt) {
                    $insert_stmt = $conn->prepare("INSERT INTO api_cache (cache_key, category_data, last_updated) VALUES ('nekos_categories', ?, NOW()) ON DUPLICATE KEY UPDATE category_data = ?, last_updated = NOW()");
                    if ($insert_stmt) {
                        $insert_stmt->bind_param("ss", $categories_json, $categories_json);
                        $insert_stmt->execute();
                    }
                }
                return $categories;
            }
        }
    }
    
    return getAvailableCategories();
}

function trackUserLogin($user_id, $conn) {
    $ip_address = $_SERVER['REMOTE_ADDR'];
    $user_agent = $_SERVER['HTTP_USER_AGENT'];
    $stmt = $conn->prepare("INSERT INTO user_sessions (user_id, login_time, ip_address, user_agent) VALUES (?, NOW(), ?, ?)");
    $stmt->bind_param("iss", $user_id, $ip_address, $user_agent);
    $stmt->execute();
    return $conn->insert_id;
}

function trackUserLogout($session_id, $conn) {
    $stmt = $conn->prepare("UPDATE user_sessions SET logout_time = NOW() WHERE id = ?");
    $stmt->bind_param("i", $session_id);
    return $stmt->execute();
}

function updateUserUsageTime($user_id, $seconds, $conn) {
    $today = date('Y-m-d');
    $check_stmt = $conn->prepare("SELECT id, total_seconds FROM user_usage_time WHERE user_id = ? AND date = ?");
    $check_stmt->bind_param("is", $user_id, $today);
    $check_stmt->execute();
    $result = $check_stmt->get_result();
    if ($result->num_rows > 0) {
        $row = $result->fetch_assoc();
        $new_seconds = $row['total_seconds'] + $seconds;
        $update_stmt = $conn->prepare("UPDATE user_usage_time SET total_seconds = ? WHERE id = ?");
        $update_stmt->bind_param("ii", $new_seconds, $row['id']);
        $update_stmt->execute();
    } else {
        $insert_stmt = $conn->prepare("INSERT INTO user_usage_time (user_id, session_start, total_seconds, date) VALUES (?, NOW(), ?, ?)");
        $insert_stmt->bind_param("iis", $user_id, $seconds, $today);
        $insert_stmt->execute();
    }
}

function updateUserSearchHistory($user_id, $keyword, $conn) {
    $keyword = $conn->real_escape_string(strtolower(trim($keyword)));
    $check_stmt = $conn->prepare("SELECT id, search_count FROM user_search_history WHERE user_id = ? AND keyword = ?");
    $check_stmt->bind_param("is", $user_id, $keyword);
    $check_stmt->execute();
    $result = $check_stmt->get_result();
    if ($result->num_rows > 0) {
        $row = $result->fetch_assoc();
        $new_count = $row['search_count'] + 1;
        $update_stmt = $conn->prepare("UPDATE user_search_history SET search_count = ?, last_searched = NOW() WHERE user_id = ? AND keyword = ?");
        $update_stmt->bind_param("iis", $new_count, $user_id, $keyword);
        $update_stmt->execute();
    } else {
        $insert_stmt = $conn->prepare("INSERT INTO user_search_history (user_id, keyword, search_count, last_searched) VALUES (?, ?, 1, NOW())");
        $insert_stmt->bind_param("is", $user_id, $keyword);
        $insert_stmt->execute();
    }
}

function getUserUsageStats($user_id, $conn) {
    $stats = ['today' => 0, 'week' => 0, 'month' => 0, 'total' => 0, 'avg_daily' => 0];
    
    $today = date('Y-m-d');
    $stmt = $conn->prepare("SELECT SUM(total_seconds) as total FROM user_usage_time WHERE user_id = ? AND date = ?");
    $stmt->bind_param("is", $user_id, $today);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['today'] = $row['total'] ?? 0;
    
    $week_start = date('Y-m-d', strtotime('monday this week'));
    $stmt = $conn->prepare("SELECT SUM(total_seconds) as total FROM user_usage_time WHERE user_id = ? AND date >= ?");
    $stmt->bind_param("is", $user_id, $week_start);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['week'] = $row['total'] ?? 0;
    
    $month_start = date('Y-m-01');
    $stmt = $conn->prepare("SELECT SUM(total_seconds) as total FROM user_usage_time WHERE user_id = ? AND date >= ?");
    $stmt->bind_param("is", $user_id, $month_start);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['month'] = $row['total'] ?? 0;
    
    $stmt = $conn->prepare("SELECT SUM(total_seconds) as total FROM user_usage_time WHERE user_id = ?");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['total'] = $row['total'] ?? 0;
    
    $month_ago = date('Y-m-d', strtotime('-30 days'));
    $stmt = $conn->prepare("SELECT AVG(total_seconds) as avg_seconds FROM user_usage_time WHERE user_id = ? AND date >= ?");
    $stmt->bind_param("is", $user_id, $month_ago);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['avg_daily'] = $row['avg_seconds'] ?? 0;
    
    return $stats;
}

function getUserSearchHistory($user_id, $conn, $limit = 5) {
    $stmt = $conn->prepare("SELECT keyword, search_count, last_searched FROM user_search_history WHERE user_id = ? ORDER BY last_searched DESC LIMIT ?");
    $stmt->bind_param("ii", $user_id, $limit);
    $stmt->execute();
    $result = $stmt->get_result();
    $search_history = [];
    while ($row = $result->fetch_assoc()) $search_history[] = $row;
    return $search_history;
}

function getUserSearchStats($user_id, $conn) {
    $stats = ['total_searches' => 0, 'unique_categories' => 0, 'most_searched' => ''];
    
    $stmt = $conn->prepare("SELECT SUM(search_count) as total FROM user_search_history WHERE user_id = ?");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['total_searches'] = $row['total'] ?? 0;
    
    $stmt = $conn->prepare("SELECT COUNT(DISTINCT keyword) as unique_count FROM user_search_history WHERE user_id = ?");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    if ($row = $stmt->get_result()->fetch_assoc()) $stats['unique_categories'] = $row['unique_count'] ?? 0;
    
    $stmt = $conn->prepare("SELECT keyword, search_count FROM user_search_history WHERE user_id = ? ORDER BY search_count DESC, last_searched DESC LIMIT 1");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($row = $result->fetch_assoc()) {
        $stats['most_searched'] = $row['keyword'] . ' (' . $row['search_count'] . ')';
    } else {
        $stats['most_searched'] = 'No searches yet';
    }
    
    return $stats;
}

// Handle AJAX requests
if (isset($_POST['update_usage']) && $isLoggedIn) {
    header('Content-Type: application/json');
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        echo json_encode(['error' => 'Security validation failed']); exit;
    }
    $user_id = $_SESSION['user_id'];
    $seconds = isset($_POST['seconds']) ? intval($_POST['seconds']) : 60;
    updateUserUsageTime($user_id, $seconds, $conn);
    $stats = getUserUsageStats($user_id, $conn);
    echo json_encode(['success' => true, 'stats' => $stats]); exit;
}

if (isset($_POST['keyword']) && $isLoggedIn) {
    header('Content-Type: application/json');
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        echo json_encode(['error' => 'Security validation failed']); exit;
    }
    $keyword = sanitize_input($_POST['keyword'], $conn);
    $user_id = $_SESSION['user_id'];
    
    if (strlen($keyword) < 2 || strlen($keyword) > 50 || !preg_match('/^[a-zA-Z0-9\s\-_]+$/', $keyword)) {
        echo json_encode(['error' => 'Invalid search keyword']); exit;
    }
    
    updateUserSearchHistory($user_id, $keyword, $conn);
    $search_history = getUserSearchHistory($user_id, $conn, 5);
    $search_stats = getUserSearchStats($user_id, $conn);
    
    $check_stmt = $conn->prepare("SELECT id, search_count FROM search_history WHERE keyword = ?");
    $check_stmt->bind_param("s", $keyword);
    $check_stmt->execute();
    $result = $check_stmt->get_result();
    if ($result->num_rows > 0) {
        $row = $result->fetch_assoc();
        $new_count = $row['search_count'] + 1;
        $update_stmt = $conn->prepare("UPDATE search_history SET search_count = ?, last_searched = NOW() WHERE keyword = ?");
        $update_stmt->bind_param("is", $new_count, $keyword);
        $update_stmt->execute();
        $update_trending = $conn->prepare("UPDATE trending_categories SET search_count = search_count + 1, last_updated = NOW() WHERE category_name = ?");
        $update_trending->bind_param("s", $keyword);
        $update_trending->execute();
    } else {
        $insert_stmt = $conn->prepare("INSERT INTO search_history (keyword, search_count, last_searched) VALUES (?, 1, NOW())");
        $insert_stmt->bind_param("s", $keyword);
        $insert_stmt->execute();
        $available_categories = getDynamicCategories($conn);
        if (in_array($keyword, $available_categories)) {
            $insert_trending = $conn->prepare("INSERT IGNORE INTO trending_categories (category_name, search_count) VALUES (?, 1)");
            $insert_trending->bind_param("s", $keyword);
            $insert_trending->execute();
        }
    }
    
    $updated_trending = getTrendingCategories($conn, 6);
    $trending_html = '';
    foreach ($updated_trending as $cat) {
        $trending_html .= '<div class="category-tag" data-category="' . htmlspecialchars($cat['category_name']) . '">';
        $trending_html .= htmlspecialchars(ucfirst($cat['category_name']));
        $trending_html .= '<span class="search-count">' . $cat['search_count'] . '</span>';
        $trending_html .= '</div>';
    }
    
    echo json_encode([
        'success' => true,
        'message' => "Search history updated for: " . $keyword,
        'search_history' => $search_history,
        'search_stats' => $search_stats,
        'trending_html' => $trending_html
    ]); exit;
}

if (isset($_POST['change_password']) && $isLoggedIn) {
    header('Content-Type: application/json');
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        echo json_encode(['error' => 'Security validation failed']); exit;
    }
    $user_id = $_SESSION['user_id'];
    $current_password = $_POST['current_password'];
    $new_password = $_POST['new_password'];
    $confirm_password = $_POST['confirm_password'];
    if (empty($current_password) || empty($new_password) || empty($confirm_password)) {
        echo json_encode(['success' => false, 'message' => 'All fields are required!']); exit;
    }
    if ($new_password !== $confirm_password) {
        echo json_encode(['success' => false, 'message' => 'New passwords do not match!']); exit;
    }
    if (strlen($new_password) < 8) {
        echo json_encode(['success' => false, 'message' => 'New password must be at least 8 characters long!']); exit;
    }
    $result = changePassword($user_id, $current_password, $new_password, $conn);
    echo json_encode($result); exit;
}

if (isset($_POST['get_search_stats']) && $isLoggedIn) {
    header('Content-Type: application/json');
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        echo json_encode(['error' => 'Security validation failed']); exit;
    }
    $user_id = $_SESSION['user_id'];
    echo json_encode([
        'success' => true,
        'search_stats' => getUserSearchStats($user_id, $conn),
        'search_history' => getUserSearchHistory($user_id, $conn, 5)
    ]); exit;
}

// Form state
$error_message = "";
$success_message = "";
$show_signup_form = false;
$reset_step = 'request';
$show_reset_form = false;

// Password reset handling
if (isset($_POST['reset_password'])) {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Security validation failed. Please try again.";
    } else {
        $email = sanitize_input($_POST['email'], $conn);
        if (!preg_match('/@gmail\.com$/', $email)) {
            $error_message = "Only Gmail accounts are allowed!";
        } else {
            $check_stmt = $conn->prepare("SELECT id FROM signup WHERE email = ?");
            $check_stmt->bind_param("s", $email);
            $check_stmt->execute();
            if ($check_stmt->get_result()->num_rows > 0) {
                $result = createPasswordResetToken($email, $conn);
                if ($result['success']) {
                    $_SESSION['reset_token'] = $result['token'];
                    $_SESSION['reset_email'] = $email;
                    $reset_step = 'verify';
                    $show_reset_form = true;
                    $success_message = "OTP sent! (Demo OTP: " . $result['otp'] . ")";
                } else {
                    $error_message = "Failed to send OTP. Please try again.";
                }
            } else {
                $error_message = "Email not found in our system.";
            }
        }
    }
}

if (isset($_POST['verify_otp'])) {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Security validation failed.";
    } else {
        $otp   = sanitize_input($_POST['otp'], $conn);
        $email = $_SESSION['reset_email'] ?? '';
        $token = $_SESSION['reset_token'] ?? '';
        if (empty($email) || empty($token)) {
            $error_message = "Reset session expired. Please start over.";
            $reset_step = 'request'; $show_reset_form = false;
        } elseif (verifyOTP($email, $otp, $token, $conn)) {
            $reset_step = 'reset'; $show_reset_form = true;
            $success_message = "OTP verified! Set your new password.";
        } else {
            $error_message = "Invalid or expired OTP.";
            $reset_step = 'verify'; $show_reset_form = true;
        }
    }
}

if (isset($_POST['new_password_submit'])) {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Security validation failed.";
    } else {
        $new_password     = $_POST['new_password'];
        $confirm_password = $_POST['confirm_password'];
        $email            = $_SESSION['reset_email'] ?? '';
        if (empty($email)) {
            $error_message = "Reset session expired."; $reset_step = 'request'; $show_reset_form = false;
        } elseif ($new_password !== $confirm_password) {
            $error_message = "Passwords do not match!"; $reset_step = 'reset'; $show_reset_form = true;
        } elseif (strlen($new_password) < 8) {
            $error_message = "Password must be at least 8 characters!"; $reset_step = 'reset'; $show_reset_form = true;
        } else {
            $hashed = password_hash($new_password, PASSWORD_DEFAULT);
            $upd = $conn->prepare("UPDATE signup SET password = ?, confirm_password = ? WHERE email = ?");
            $upd->bind_param("sss", $hashed, $hashed, $email);
            if ($upd->execute()) {
                $success_message = "Password reset successfully! You can now log in.";
                unset($_SESSION['reset_token'], $_SESSION['reset_email']);
                $reset_step = 'complete'; $show_reset_form = false;
            } else {
                $error_message = "Error resetting password."; $reset_step = 'reset'; $show_reset_form = true;
            }
        }
    }
}

// Login handling
if (isset($_POST['login'])) {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Security validation failed. Please try again.";
        goto endLogin;
    }

    $email    = sanitize_input($_POST['email'], $conn);
    $password = $_POST['password'];

    if (check_brute_force($email, $conn)) {
        $error_message = "Too many failed attempts. Please try again in 30 minutes.";
        goto endLogin;
    }

    $lock_check = $conn->prepare("
        SELECT failed_attempts, is_locked, unlock_time 
        FROM login 
        WHERE email = ?
        ORDER BY attempt_time DESC
        LIMIT 1
    ");
    $lock_check->bind_param("s", $email);
    $lock_check->execute();
    $lock_result = $lock_check->get_result();

    $previous_failed_attempts = 0;
    $account_locked = false;
    $unlock_time = null;

    if ($lock_result->num_rows > 0) {
        $lock_data = $lock_result->fetch_assoc();
        $previous_failed_attempts = $lock_data['failed_attempts'];
        $account_locked = $lock_data['is_locked'];
        $unlock_time = $lock_data['unlock_time'];

        if ($account_locked == 1 && $unlock_time && time() < strtotime($unlock_time)) {
            $error_message = "Account is temporarily locked. Try again after " . $unlock_time;
            goto endLogin;
        }
    }

    $stmt = $conn->prepare("SELECT id, email, password, date_created FROM signup WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows > 0) {
        $user = $result->fetch_assoc();

        if (password_verify($password, $user['password'])) {
            $_SESSION['user_id']      = $user['id'];
            $_SESSION['user_email']   = $user['email'];
            $_SESSION['username']     = explode('@', $user['email'])[0];
            $_SESSION['user_created'] = $user['date_created'];
            $_SESSION['last_activity']= time();

            $session_id = trackUserLogin($user['id'], $conn);
            $_SESSION['session_id'] = $session_id;

            $ins = $conn->prepare("INSERT INTO login (email, attempt_time, status, failed_attempts, is_locked, unlock_time, ip_address, user_agent) VALUES (?, NOW(), 'success', 0, 0, NULL, ?, ?)");
            $ins->bind_param("sss", $email, $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_USER_AGENT']);
            $ins->execute();

            header("Location: index.php");
            exit();
            goto endLogin;
        }

        $new_attempts  = $previous_failed_attempts + 1;
        $is_locked     = 0;
        $new_unlock    = NULL;
        $error_message = "Invalid email or password!";

        if ($new_attempts >= 5) {
            $is_locked  = 1;
            $new_unlock = date('Y-m-d H:i:s', time() + 1800);
            $error_message = "Too many failed attempts. Account locked for 30 minutes.";
        }

        $ins_fail = $conn->prepare("INSERT INTO login (email, attempt_time, status, failed_attempts, is_locked, unlock_time, ip_address, user_agent) VALUES (?, NOW(), 'failed', ?, ?, ?, ?, ?)");
        $ins_fail->bind_param("siisss", $email, $new_attempts, $is_locked, $new_unlock, $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_USER_AGENT']);
        $ins_fail->execute();

    } else {
        $error_message = "Invalid email or password!";
    }

    endLogin:
}

// Signup handling
if (isset($_POST['signup'])) {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error_message = "Security validation failed.";
    } else {
        $show_signup_form  = true;
        $email             = sanitize_input($_POST['email'], $conn);
        $password          = $_POST['password'];
        $confirm_password  = $_POST['confirm_password'];

        if (empty($email) || empty($password) || empty($confirm_password)) {
            $error_message = "All fields are required!";
        } elseif ($password !== $confirm_password) {
            $error_message = "Passwords do not match!";
        } elseif (strlen($password) < 8) {
            $error_message = "Password must be at least 8 characters long!";
        } elseif (!validate_email($email)) {
            $error_message = "Invalid email! Only Gmail accounts are allowed.";
        } else {
            $check_stmt = $conn->prepare("SELECT id FROM signup WHERE email = ?");
            $check_stmt->bind_param("s", $email);
            $check_stmt->execute();
            if ($check_stmt->get_result()->num_rows > 0) {
                $error_message = "Email already registered!";
            } else {
                $hashed = password_hash($password, PASSWORD_DEFAULT);
                $ins = $conn->prepare("INSERT INTO signup (email, password, confirm_password, date_created) VALUES (?, ?, ?, NOW())");
                $ins->bind_param("sss", $email, $hashed, $hashed);
                if ($ins->execute()) {
                    $success_message  = "Account created successfully! You can now log in.";
                    $show_signup_form = false;
                    $_POST = array();
                } else {
                    $error_message = "Error creating account. Please try again.";
                }
            }
        }
    }
}

function updateSearchHistory($keyword, $conn) {
    $keyword = $conn->real_escape_string(strtolower(trim($keyword)));
    $check_stmt = $conn->prepare("SELECT id, search_count FROM search_history WHERE keyword = ?");
    $check_stmt->bind_param("s", $keyword);
    $check_stmt->execute();
    $result = $check_stmt->get_result();
    if ($result->num_rows > 0) {
        $row = $result->fetch_assoc();
        $new_count = $row['search_count'] + 1;
        $upd = $conn->prepare("UPDATE search_history SET search_count = ?, last_searched = NOW() WHERE keyword = ?");
        $upd->bind_param("is", $new_count, $keyword);
        $upd->execute();
        $upd2 = $conn->prepare("UPDATE trending_categories SET search_count = search_count + 1, last_updated = NOW() WHERE category_name = ?");
        $upd2->bind_param("s", $keyword);
        $upd2->execute();
    } else {
        $ins = $conn->prepare("INSERT INTO search_history (keyword, search_count, last_searched) VALUES (?, 1, NOW())");
        $ins->bind_param("s", $keyword);
        $ins->execute();
        $available_categories = getDynamicCategories($conn);
        if (in_array($keyword, $available_categories)) {
            $ins2 = $conn->prepare("INSERT IGNORE INTO trending_categories (category_name, search_count) VALUES (?, 1)");
            $ins2->bind_param("s", $keyword);
            $ins2->execute();
        }
    }
    return true;
}

function getTrendingCategories($conn, $limit = 6) {
    $stmt = $conn->prepare("SELECT category_name, search_count FROM trending_categories WHERE is_active = TRUE ORDER BY search_count DESC, last_updated DESC LIMIT ?");
    $stmt->bind_param("i", $limit);
    $stmt->execute();
    $result = $stmt->get_result();
    $trending = [];
    $available = getDynamicCategories($conn);
    while ($row = $result->fetch_assoc()) {
        if (in_array($row['category_name'], $available)) {
            $trending[] = $row;
        }
    }
    if (empty($trending)) {
        $trending = getPopularSearches($conn, $limit);
        foreach ($trending as $cat) {
            $ins = $conn->prepare("INSERT IGNORE INTO trending_categories (category_name, search_count) VALUES (?, ?)");
            $ins->bind_param("si", $cat['keyword'], $cat['search_count']);
            $ins->execute();
        }
    }
    return $trending;
}

function updateTrendingCategories($conn) {
    $popular = getPopularSearches($conn, 12);
    $available = getDynamicCategories($conn);
    $conn->query("UPDATE trending_categories SET is_active = FALSE");
    $count = 0;
    foreach ($popular as $search) {
        if ($count >= 12) break;
        $keyword = $search['keyword'];
        if (in_array($keyword, $available)) {
            $chk = $conn->prepare("SELECT id FROM trending_categories WHERE category_name = ?");
            $chk->bind_param("s", $keyword);
            $chk->execute();
            if ($chk->get_result()->num_rows > 0) {
                $upd = $conn->prepare("UPDATE trending_categories SET search_count = ?, last_updated = NOW(), is_active = TRUE WHERE category_name = ?");
                $upd->bind_param("is", $search['search_count'], $keyword);
                $upd->execute();
            } else {
                $ins = $conn->prepare("INSERT INTO trending_categories (category_name, search_count, is_active) VALUES (?, ?, TRUE)");
                $ins->bind_param("si", $keyword, $search['search_count']);
                $ins->execute();
            }
            $count++;
        }
    }
    return true;
}

function getPopularSearches($conn, $limit = 6) {
    $stmt = $conn->prepare("SELECT keyword, search_count FROM search_history ORDER BY search_count DESC, last_searched DESC LIMIT ?");
    $stmt->bind_param("i", $limit);
    $stmt->execute();
    $result = $stmt->get_result();
    $popular = [];
    while ($row = $result->fetch_assoc()) $popular[] = $row;
    return $popular;
}

function initializeData($conn) {
    $chk = $conn->prepare("SELECT COUNT(*) as count FROM search_history");
    $chk->execute();
    $row = $chk->get_result()->fetch_assoc();
    if ($row['count'] == 0) {
        $sample = ['neko'=>25,'kitsune'=>18,'happy'=>22,'dance'=>15,'blush'=>12,'wink'=>10,'punch'=>8,'hug'=>14,'pat'=>9,'waifu'=>20,'husbando'=>16,'cry'=>7];
        foreach ($sample as $keyword => $count) {
            $ins = $conn->prepare("INSERT INTO search_history (keyword, search_count, last_searched) VALUES (?, ?, NOW())");
            $ins->bind_param("si", $keyword, $count);
            $ins->execute();
        }
    }
    $chk2 = $conn->prepare("SELECT COUNT(*) as count FROM trending_categories WHERE is_active = TRUE");
    $chk2->execute();
    $row2 = $chk2->get_result()->fetch_assoc();
    if ($row2['count'] == 0) updateTrendingCategories($conn);
}

initializeData($conn);
$trending_categories = getTrendingCategories($conn, 6);

if (isset($_GET['refresh_trending']) && $isLoggedIn) {
    updateTrendingCategories($conn);
    $trending_categories = getTrendingCategories($conn, 6);
    $success_message = "Trending categories updated!";
}

if (isset($_GET['logout'])) {
    if (isset($_SESSION['session_id'])) trackUserLogout($_SESSION['session_id'], $conn);
    session_destroy();
    session_start();
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    header("Location: index.php");
    exit();
}

if ($isLoggedIn) {
    $user_id       = $_SESSION['user_id'];
    $usage_stats   = getUserUsageStats($user_id, $conn);
    $user_search_history = getUserSearchHistory($user_id, $conn, 5);
    $search_stats  = getUserSearchStats($user_id, $conn);

    function formatTime($seconds) {
        if ($seconds < 60)    return intval($seconds) . " sec";
        if ($seconds < 3600)  return floor($seconds / 60) . " min";
        $h = floor($seconds / 3600); $m = floor(($seconds % 3600) / 60);
        return $h . "h " . $m . "m";
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AnimeGIF - Discover Amazing Anime Content</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="floating-shapes">
        <div class="shape"></div><div class="shape"></div>
        <div class="shape"></div><div class="shape"></div>
        <div class="sparkle"></div><div class="sparkle"></div>
        <div class="sparkle"></div><div class="sparkle"></div>
    </div>

    <?php if (!$isLoggedIn): ?>
    <div class="auth-modal hidden" id="auth-modal">
        <div class="auth-container">
            <button class="close-modal" id="close-modal"><i class="fas fa-times"></i></button>
            <div class="auth-header">
                <h2 class="auth-title" id="auth-title">
                    <?php
                    if ($show_reset_form && $reset_step === 'request')   echo 'Reset Password';
                    elseif ($show_reset_form && $reset_step === 'verify') echo 'Verify OTP';
                    elseif ($show_reset_form && $reset_step === 'reset')  echo 'Set New Password';
                    elseif ($reset_step === 'complete')                   echo 'Password Reset';
                    else echo ($show_signup_form ? 'Join AnimeGIF' : 'Welcome to AnimeGIF');
                    ?>
                </h2>
                <p class="auth-subtitle" id="auth-subtitle">
                    <?php
                    if ($show_reset_form && $reset_step === 'request')   echo 'Enter your email to receive OTP';
                    elseif ($show_reset_form && $reset_step === 'verify') echo 'Enter the OTP sent to your email';
                    elseif ($show_reset_form && $reset_step === 'reset')  echo 'Create a new password';
                    elseif ($reset_step === 'complete')                   echo 'Password reset successfully';
                    else echo ($show_signup_form ? 'Create your account to get started' : 'Please log in to access our collection');
                    ?>
                </p>
            </div>
            <?php if ($error_message): ?>
                <div class="message error-message"><?php echo htmlspecialchars($error_message); ?></div>
            <?php endif; ?>
            <?php if ($success_message && $reset_step !== 'complete'): ?>
                <div class="message success-message"><?php echo htmlspecialchars($success_message); ?></div>
            <?php endif; ?>
            <?php if ($reset_step === 'complete'): ?>
                <div class="message success-message"><?php echo htmlspecialchars($success_message); ?></div>
                <div class="auth-switch" style="margin-top:20px;">
                    <a id="complete-back-to-login" style="cursor:pointer;color:var(--primary);">Click here to log in</a>
                </div>
            <?php endif; ?>

            <!-- LOGIN FORM -->
            <form class="auth-form <?php echo ($show_signup_form || $show_reset_form || $reset_step==='complete') ? 'hidden' : ''; ?>" id="login-form" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <div class="form-group">
                    <label class="form-label">Email</label>
                    <input type="email" class="form-input" name="email" placeholder="Enter your Gmail address" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Password</label>
                    <input type="password" class="form-input" name="password" placeholder="Enter your password" required>
                </div>
                <div class="forgot-password-link">
                    <a id="forgot-password-link" style="cursor:pointer;">Forgot Password?</a>
                </div>
                <button type="submit" class="form-submit" name="login">Log In</button>
                <div class="auth-switch">Don't have an account? <a id="switch-to-signup" style="cursor:pointer;">Sign Up</a></div>
            </form>

            <!-- SIGNUP FORM -->
            <form class="auth-form <?php echo ($show_signup_form && !$show_reset_form && $reset_step!=='complete') ? '' : 'hidden'; ?>" id="signup-form" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <div class="form-group">
                    <label class="form-label">Gmail Address</label>
                    <input type="email" class="form-input" name="email" placeholder="Enter your Gmail address"
                        value="<?php echo isset($_POST['email']) ? htmlspecialchars($_POST['email']) : ''; ?>"
                        pattern="[a-zA-Z0-9._%+\-]+@gmail\.com$" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Password (min 8 characters)</label>
                    <input type="password" class="form-input" name="password" placeholder="Create a password" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Confirm Password</label>
                    <input type="password" class="form-input" name="confirm_password" placeholder="Confirm your password" required>
                </div>
                <button type="submit" class="form-submit" name="signup">Create Account</button>
                <div class="auth-switch">Already have an account? <a id="switch-to-login" style="cursor:pointer;">Log In</a></div>
            </form>

            <!-- PASSWORD RESET REQUEST -->
            <form class="auth-form <?php echo ($show_reset_form && $reset_step==='request') ? '' : 'hidden'; ?>" id="reset-request-form" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <div class="form-group">
                    <label class="form-label">Gmail Address</label>
                    <input type="email" class="form-input" name="email" placeholder="Enter your Gmail address" required>
                </div>
                <button type="submit" class="form-submit" name="reset_password">Send Reset OTP</button>
                <div class="auth-switch">Remember your password? <a id="reset-back-to-login" style="cursor:pointer;">Back to Login</a></div>
            </form>

            <!-- OTP VERIFICATION -->
            <form class="auth-form <?php echo ($show_reset_form && $reset_step==='verify') ? '' : 'hidden'; ?>" id="otp-verify-form" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <div class="form-group">
                    <label class="form-label">OTP Code</label>
                    <input type="text" class="form-input" name="otp" placeholder="Enter 6-digit OTP" required>
                </div>
                <button type="submit" class="form-submit" name="verify_otp">Verify OTP</button>
            </form>

            <!-- NEW PASSWORD -->
            <form class="auth-form <?php echo ($show_reset_form && $reset_step==='reset') ? '' : 'hidden'; ?>" id="new-password-form" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <div class="form-group">
                    <label class="form-label">New Password (min 8 characters)</label>
                    <input type="password" class="form-input" name="new_password" placeholder="Enter new password" required>
                </div>
                <div class="form-group">
                    <label class="form-label">Confirm New Password</label>
                    <input type="password" class="form-input" name="confirm_password" placeholder="Confirm new password" required>
                </div>
                <button type="submit" class="form-submit" name="new_password_submit">Reset Password</button>
            </form>
        </div>
    </div>
    <?php endif; ?>

    <header class="creative-header">
        <div class="container">
            <div class="header-content">
                <div class="logo-section">
                    <div class="logo"><i class="fas fa-play-circle"></i> ANIMEGIF</div>
                </div>
                <nav class="centered-nav">
                    <button class="nav-item active" data-section="dashboard"><i class="fas fa-home"></i><span>Dashboard</span></button>
                    <button class="nav-item" data-section="search"><i class="fas fa-search"></i><span>Search GIF</span></button>
                    <button class="nav-item" data-section="account"><i class="fas fa-user"></i><span>Account</span></button>
                </nav>
                <div class="auth-section">
                    <?php if (!$isLoggedIn): ?>
                    <div class="auth-buttons">
                        <button class="auth-btn login-btn" id="header-login">Log In</button>
                        <button class="auth-btn signup-btn" id="header-signup">Sign Up</button>
                    </div>
                    <?php else: ?>
                    <div class="user-profile" id="user-profile">
                        <div class="user-avatar"><?php echo strtoupper(substr($username, 0, 1)); ?></div>
                        <span class="user-name"><?php echo htmlspecialchars($username); ?></span>
                        <div class="user-dropdown">
                            <a href="?logout=true" class="dropdown-item"><i class="fas fa-sign-out-alt"></i><span>Log Out</span></a>
                        </div>
                    </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </header>

    <main class="main-content">
        <div class="container">
            <!-- DASHBOARD -->
            <section id="dashboard-section" class="content-section active">
                <div class="dashboard-hero">
                    <h1 class="dashboard-title">Discover Amazing Anime Content</h1>
                    <p class="dashboard-subtitle">Explore thousands of high-quality anime GIFs from your favourite series</p>
                    <?php if ($isLoggedIn): ?>
                    <div class="quick-stats">
                        <div class="stat-card">
                            <div class="stat-icon"><i class="fas fa-clock"></i></div>
                            <div class="stat-value"><?php echo formatTime($usage_stats['total']); ?></div>
                            <div class="stat-label">Total Usage Time</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-icon"><i class="fas fa-search"></i></div>
                            <div class="stat-value" id="total-searches-value"><?php echo $search_stats['total_searches']; ?></div>
                            <div class="stat-label">Total Searches</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-icon"><i class="fas fa-fire"></i></div>
                            <div class="stat-value" id="unique-categories-value"><?php echo $search_stats['unique_categories']; ?></div>
                            <div class="stat-label">Unique Categories</div>
                        </div>
                    </div>
                    <div class="search-stats-widget">
                        <div class="stat-mini">
                            <i class="fas fa-clock"></i>
                            <div class="stat-mini-info">
                                <div class="stat-mini-label">Session Time</div>
                                <div class="stat-mini-value" id="session-time">0s</div>
                            </div>
                        </div>
                        <div class="stat-mini">
                            <i class="fas fa-images"></i>
                            <div class="stat-mini-info">
                                <div class="stat-mini-label">Current Category</div>
                                <div class="stat-mini-value" id="current-category-display">Neko</div>
                            </div>
                        </div>
                    </div>
                    <?php endif; ?>
                </div>

                <div class="trending-section">
                    <div class="trending-header">
                        <h2 class="section-title">Trending Categories</h2>
                        <?php if ($isLoggedIn): ?>
                        <button class="refresh-trending" id="refresh-trending">
                            <i class="fas fa-sync-alt"></i> Refresh Trends
                        </button>
                        <?php endif; ?>
                    </div>
                    <div class="category-tags" id="trending-categories">
                        <?php if (count($trending_categories) > 0): ?>
                            <?php foreach ($trending_categories as $cat): ?>
                            <div class="category-tag" data-category="<?php echo htmlspecialchars($cat['category_name']); ?>">
                                <?php echo htmlspecialchars(ucfirst($cat['category_name'])); ?>
                                <span class="search-count"><?php echo $cat['search_count']; ?></span>
                            </div>
                            <?php endforeach; ?>
                        <?php else: ?>
                            <div class="category-tag" data-category="neko">Neko<span class="search-count">25</span></div>
                            <div class="category-tag" data-category="kitsune">Kitsune<span class="search-count">18</span></div>
                            <div class="category-tag" data-category="happy">Happy<span class="search-count">22</span></div>
                            <div class="category-tag" data-category="dance">Dance<span class="search-count">15</span></div>
                            <div class="category-tag" data-category="blush">Blush<span class="search-count">12</span></div>
                            <div class="category-tag" data-category="wink">Wink<span class="search-count">10</span></div>
                        <?php endif; ?>
                    </div>

                    <h2 class="section-title">Featured Content</h2>
                    <?php if ($isLoggedIn): ?>
                    <div class="featured-controls">
                        <button class="featured-btn" id="refresh-featured-btn">
                            <i class="fas fa-sync-alt"></i> Refresh Featured
                        </button>
                        <div class="featured-info">
                            Current: <strong id="current-featured-category">Neko</strong>
                        </div>
                    </div>
                    <?php endif; ?>
                    <div class="gif-grid dashboard-grid" id="dashboard-gif-grid">
                        <div class="loading">
                            <div class="loading-spinner"></div>
                            <?php echo $isLoggedIn ? 'Loading featured content...' : 'Please log in to access anime content...'; ?>
                        </div>
                    </div>
                    <div class="try-now-section">
                        <button class="try-now-btn" id="try-now-btn">
                            <i class="fas fa-play-circle"></i> Try It Now
                        </button>
                    </div>
                </div>
            </section>

            <!-- SEARCH -->
            <section id="search-section" class="content-section">
                <div class="search-section">
                    <div class="search-container">
                        <h2 class="section-title">Search Anime Content</h2>
                        <div class="search-box">
                            <input type="text" class="search-input" id="search-input"
                                placeholder="<?php echo $isLoggedIn ? 'Search for anime GIFs...' : 'Please log in to search...'; ?>"
                                <?php echo !$isLoggedIn ? 'disabled' : ''; ?>>
                            <button class="search-btn" id="search-btn" <?php echo !$isLoggedIn ? 'disabled' : ''; ?>>
                                <i class="fas fa-search"></i> Search
                            </button>
                        </div>
                        <?php if ($isLoggedIn): ?>
                        <div class="action-buttons">
                            <button class="action-btn" id="random-btn"><i class="fas fa-random"></i> Random</button>
                            <button class="action-btn" id="view-toggle"><i class="fas fa-th"></i> Grid View</button>
                        </div>
                        <?php endif; ?>
                    </div>

                    <?php if ($isLoggedIn && count($user_search_history) > 0): ?>
                    <div class="search-history-section">
                        <h3 class="section-title">Your Recent Searches</h3>
                        <div class="search-history-scroll" id="search-history-scroll">
                            <?php foreach ($user_search_history as $s): ?>
                            <div class="search-history-item" data-keyword="<?php echo htmlspecialchars($s['keyword']); ?>">
                                <div class="search-history-keyword"><?php echo htmlspecialchars(ucfirst($s['keyword'])); ?></div>
                                <div class="search-history-count"><?php echo $s['search_count']; ?> search<?php echo $s['search_count'] > 1 ? 'es' : ''; ?></div>
                            </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                    <?php endif; ?>

                    <div class="gif-grid search-grid" id="search-gif-grid">
                        <div class="loading">
                            <div class="loading-spinner"></div>
                            <?php echo $isLoggedIn ? 'Ready to search...' : 'Please log in to search...'; ?>
                        </div>
                    </div>
                    <div class="pagination" id="pagination" style="display:none;">
                        <button class="pagination-btn" id="prev-btn" disabled><i class="fas fa-chevron-left"></i> Previous</button>
                        <div class="pagination-info" id="page-info">Page 1 of 1</div>
                        <button class="pagination-btn" id="next-btn" disabled>Next <i class="fas fa-chevron-right"></i></button>
                    </div>
                </div>
            </section>

            <!-- ACCOUNT -->
            <section id="account-section" class="content-section">
                <div class="account-section">
                    <h2 class="section-title">Account Statistics</h2>
                    <?php if ($isLoggedIn): ?>
                    <div class="account-stats">
                        <div class="account-card">
                            <h3><i class="fas fa-chart-line"></i> Usage Statistics</h3>
                            <table class="stats-table">
                                <tbody>
                                    <tr><td>Today</td><td class="time-value"><?php echo formatTime($usage_stats['today']); ?></td></tr>
                                    <tr><td>This Week</td><td class="time-value"><?php echo formatTime($usage_stats['week']); ?></td></tr>
                                    <tr><td>This Month</td><td class="time-value"><?php echo formatTime($usage_stats['month']); ?></td></tr>
                                    <tr><td>All Time</td><td class="time-value"><?php echo formatTime($usage_stats['total']); ?></td></tr>
                                    <tr><td>Daily Average</td><td class="time-value"><?php echo formatTime($usage_stats['avg_daily']); ?></td></tr>
                                </tbody>
                            </table>
                        </div>
                        <div class="account-card">
                            <h3><i class="fas fa-search"></i> Search Activity</h3>
                            <table class="stats-table">
                                <tbody>
                                    <tr><td>Total Searches</td><td class="time-value" id="account-total-searches"><?php echo $search_stats['total_searches']; ?></td></tr>
                                    <tr><td>Unique Categories</td><td class="time-value" id="account-unique-categories"><?php echo $search_stats['unique_categories']; ?></td></tr>
                                    <tr><td>Most Searched</td><td class="time-value" id="account-most-searched"><?php echo htmlspecialchars($search_stats['most_searched']); ?></td></tr>
                                    <tr><td>Account Created</td><td class="time-value"><?php echo date('M j, Y', strtotime($_SESSION['user_created'] ?? 'now')); ?></td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                    <div class="account-card">
                        <h3><i class="fas fa-key"></i> Account Security</h3>
                        <button class="change-password-btn" id="change-password-btn"><i class="fas fa-lock"></i> Change Password</button>
                        <div id="password-change-notification" class="password-notification" style="display:none;"></div>
                        <form class="change-password-form" id="change-password-form">
                            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                            <div class="form-group">
                                <label class="form-label">Current Password</label>
                                <input type="password" class="form-input" id="current-password" name="current_password" placeholder="Enter current password" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">New Password (min 8 characters)</label>
                                <input type="password" class="form-input" id="new-password" name="new_password" placeholder="Enter new password" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Confirm New Password</label>
                                <input type="password" class="form-input" id="confirm-password" name="confirm_password" placeholder="Confirm new password" required>
                            </div>
                            <button type="submit" class="form-submit" id="change-password-submit">Update Password</button>
                        </form>
                    </div>
                    <?php else: ?>
                    <div class="account-card">
                        <div style="text-align:center;padding:60px 20px;">
                            <i class="fas fa-user-lock" style="font-size:4rem;color:var(--primary);margin-bottom:20px;opacity:0.7;"></i>
                            <h3 style="color:var(--primary);margin-bottom:15px;font-size:1.8rem;">Account Features Locked</h3>
                            <p style="color:#cbd5e1;margin-bottom:30px;font-size:1.1rem;">Log in to view your statistics and manage your account.</p>
                            <div style="display:flex;gap:15px;justify-content:center;flex-wrap:wrap;">
                                <button class="auth-btn login-btn" id="account-login-btn">Log In</button>
                                <button class="auth-btn signup-btn" id="account-signup-btn">Create Account</button>
                            </div>
                        </div>
                    </div>
                    <?php endif; ?>
                </div>
            </section>
        </div>
    </main>

    <footer>
        <div class="container">
            <p>AnimeGIF &copy; 2025 - Your ultimate destination for anime content</p>
        </div>
    </footer>

    <!-- AI CHAT ASSISTANT -->
    <div class="ai-chat-btn" id="ai-chat-btn" title="AI Assistant">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
            <circle cx="9" cy="10" r="1" fill="white"/><circle cx="12" cy="10" r="1" fill="white"/><circle cx="15" cy="10" r="1" fill="white"/>
        </svg>
        <span class="ai-chat-tooltip">AI Assistant</span>
    </div>

    <div class="ai-chat-window" id="ai-chat-window">
        <div class="ai-chat-header">
            <div class="ai-chat-header-left">
                <div class="ai-chat-avatar">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 8v4m0 4h.01"/></svg>
                </div>
                <div>
                    <div class="ai-chat-title">AI Assistant</div>
                    <div class="ai-chat-subtitle">Ask about anime GIFs and features</div>
                </div>
            </div>
            <button class="ai-chat-close" id="ai-chat-close"><i class="fas fa-times"></i></button>
        </div>
        <div class="ai-chat-messages" id="ai-chat-messages">
            <div class="ai-message ai-msg-bot">
                <div class="ai-msg-avatar"></div>
                <div class="ai-msg-bubble">Hi! I'm your AnimeGIF assistant. Ask me about categories, features, how to search, or anything about this site! 👋</div>
            </div>
        </div>
        <div class="ai-chat-input-area">
            <input type="text" class="ai-chat-input" id="ai-chat-input" placeholder="Ask about AnimeGIF..." maxlength="300">
            <button class="ai-chat-send" id="ai-chat-send">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
            </button>
        </div>
    </div>

    <style>
        .password-notification { margin:15px 0; padding:12px 16px; border-radius:12px; font-weight:500; display:flex; align-items:center; gap:12px; animation:slideIn 0.3s ease-out; }
        .password-notification.success { background:rgba(16,185,129,0.15); border:1px solid rgba(16,185,129,0.3); color:#10b981; }
        .password-notification.error { background:rgba(239,68,68,0.15); border:1px solid rgba(239,68,68,0.3); color:#ef4444; }
        .featured-controls { display:flex; align-items:center; gap:15px; justify-content:center; margin:20px 0; flex-wrap:wrap; }
        .featured-btn { display:inline-flex; align-items:center; gap:8px; padding:12px 20px; background:rgba(99,102,241,0.15); border:1px solid rgba(99,102,241,0.3); color:var(--primary); border-radius:var(--radius); cursor:pointer; transition:var(--transition); font-weight:600; font-size:0.9rem; }
        .featured-btn:hover { background:rgba(99,102,241,0.25); border-color:var(--primary); transform:translateY(-2px); }
        .featured-info { background:rgba(255,255,255,0.05); padding:8px 16px; border-radius:50px; border:1px solid rgba(99,102,241,0.2); color:#cbd5e1; font-size:0.9rem; }
        .featured-info strong { color:var(--primary); font-weight:600; }
        .search-stats-widget { display:flex; gap:20px; justify-content:center; margin-top:30px; padding-top:30px; border-top:1px solid rgba(255,255,255,0.1); flex-wrap:wrap; }
        .stat-mini { display:flex; align-items:center; gap:12px; background:rgba(99,102,241,0.08); padding:12px 18px; border-radius:50px; border:1px solid rgba(99,102,241,0.15); transition:var(--transition); }
        .stat-mini:hover { background:rgba(99,102,241,0.15); border-color:var(--primary); }
        .stat-mini i { font-size:1.4rem; color:var(--primary); }
        .stat-mini-info { text-align:left; }
        .stat-mini-label { color:#94a3b8; font-size:0.8rem; font-weight:500; }
        .stat-mini-value { color:var(--primary); font-size:1.1rem; font-weight:700; }
        @keyframes slideIn { from{opacity:0;transform:translateY(-10px)} to{opacity:1;transform:translateY(0)} }
        @keyframes fadeOut  { from{opacity:1;transform:translateY(0)} to{opacity:0;transform:translateY(-10px)} }
        @keyframes trendingBump {
            0%   { transform: scale(1); }
            40%  { transform: scale(1.12); box-shadow: 0 0 0 4px rgba(99,102,241,0.45); }
            100% { transform: scale(1); }
        }
        .trending-bump { animation: trendingBump 0.4s cubic-bezier(0.34,1.56,0.64,1) forwards; }
        #trending-categories .category-tag { transition: transform 0.35s cubic-bezier(0.4,0,0.2,1), opacity 0.2s ease; }
    </style>

    <script>
    // ─── Config ──────────────────────────────────────────────────────────────────
    const API_BASE_URL   = 'https://nekos.best/api/v2';
    const csrfToken      = '<?php echo $_SESSION['csrf_token']; ?>';
    const isLoggedIn     = <?php echo $isLoggedIn ? 'true' : 'false'; ?>;

    // FIX: deduplicated valid categories list
    const validCategories = [
        'neko','husbando','kitsune','waifu','shinobu','megumin','uniform','maid',
        'marin','selfies','wave','wink','tea','bonk','punch','poke','bully','pat',
        'kiss','kick','happy','hold','hug','cuddle','cry','smug','blush','sleep',
        'highfive','handhold','bite','glomp','slap','kill','run','facepalm',
        'confused','bow','tease','feed','angry','baka','bleh','blowkiss','bored',
        'carry','clap','dance','handshake','laugh','lick','love','nom','nope',
        'nyah','peck','salute','shoot','shocked','shrug','sip','stare','tableflip',
        'teehee','think','thumbsup','tickle','wag','yawn','yeet'
    ];

    // ─── AI Chat ─────────────────────────────────────────────────────────────────
    // FIX: Rule-based AI chatbot — no direct Anthropic API call from browser.
    // Responses are generated client-side using a knowledge base, so they are
    // always accurate and never fail due to missing auth headers.

    const KB = {
        categories: validCategories,
        features: [
            'Search anime GIFs by category name',
            'Browse trending categories updated in real-time',
            'View and track your personal search history',
            'Monitor your usage time (today / week / month / all-time)',
            'Change your account password securely',
            'Random GIF discovery with the Random button',
            'Toggle between Grid view and List view in Search',
            'Share or open any GIF in fullscreen',
            'Refresh Featured content to see a new random category',
        ],
        account: [
            'A Gmail address (@gmail.com) is required to sign up',
            'Passwords must be at least 8 characters long',
            'You can reset your password via the "Forgot Password?" link using a 6-digit OTP',
            'After 5 failed login attempts the account is locked for 30 minutes',
            'Usage time is tracked automatically while you browse',
            'Your search history is saved and shown in the Search section',
        ],
    };

    // FIX: Broader, intent-based matching — greetings, general questions, etc. all pass through
    function buildReply(msg) {
        const m = msg.toLowerCase().trim();

        // ── Greetings ──────────────────────────────────────────────────────────
        if (/^(hi|hello|hey|sup|yo|howdy|greetings|good (morning|afternoon|evening))[\s!?]*$/.test(m)) {
            return "Hey there! 👋 I'm your AnimeGIF assistant. Ask me anything about the site — categories, features, account help, or how to search!";
        }

        // ── Thanks ─────────────────────────────────────────────────────────────
        if (/\b(thank(s| you)|thx|ty)\b/.test(m)) {
            return "You're welcome! 😊 Let me know if there's anything else I can help you with.";
        }

        // ── What can you do / help ─────────────────────────────────────────────
        if (/\b(what can you do|what do you do|help|capabilities|assist)\b/.test(m)) {
            return "I can help you with:\n• Finding the right anime GIF category\n• Explaining site features\n• Account & password questions\n• How to search, use trending, or manage your history\n\nJust ask! 🎌";
        }

        // ── Categories ─────────────────────────────────────────────────────────
        if (/\b(categor(y|ies)|list|available|what.*search|gif type)\b/.test(m)) {
            const sample = validCategories.slice(0, 12).join(', ');
            return `We have ${validCategories.length} GIF categories! Some popular ones: ${sample} … and many more.\n\nType any category name in the Search box to load its GIFs. 🎴`;
        }

        // ── Specific category lookup ───────────────────────────────────────────
        for (const cat of validCategories) {
            if (m.includes(cat)) {
                return `"${cat}" is a valid category! Head to the Search tab and type "${cat}" to see those GIFs. 🎌`;
            }
        }

        // ── Search how-to ──────────────────────────────────────────────────────
        if (/\b(how.*search|search.*how|find gif|look.*up|find.*anime)\b/.test(m)) {
            return "To search:\n1. Click the 'Search GIF' tab in the top navigation\n2. Type a category name (e.g. neko, dance, hug) in the search box\n3. Hit Search or press Enter\n\nYou can also click any Trending Category tag to load it instantly! 🔍";
        }

        // ── Trending ───────────────────────────────────────────────────────────
        if (/\btrending\b/.test(m)) {
            return "Trending categories are shown on the Dashboard and update based on what everyone is searching. Click any tag to load those GIFs, or use 'Refresh Trends' to get the latest rankings. 📈";
        }

        // ── Random ─────────────────────────────────────────────────────────────
        if (/\brandom\b/.test(m)) {
            return "The 'Random' button (in the Search section) picks a surprise category and loads its GIFs instantly — great for discovering new content! 🎲";
        }

        // ── Account / signup / login ───────────────────────────────────────────
        if (/\b(sign ?up|register|creat.*account|join)\b/.test(m)) {
            return "To create an account:\n1. Click 'Sign Up' in the top-right corner\n2. Enter a Gmail address (@gmail.com only)\n3. Choose a password of at least 8 characters\n4. Click 'Create Account'\n\nThat's it! 🎉";
        }

        if (/\b(log ?in|sign ?in|login)\b/.test(m)) {
            return "To log in, click the 'Log In' button in the top-right, enter your Gmail and password, then hit Log In. If you've forgotten your password, use the 'Forgot Password?' link to reset it via OTP. 🔑";
        }

        if (/\b(password|forgot|reset|change.*pass|pass.*change)\b/.test(m)) {
            return "Password options:\n• **Forgot password** — click 'Forgot Password?' on the login form, enter your Gmail, and enter the 6-digit OTP you receive.\n• **Change password** — go to the Account tab, click 'Change Password', enter your current and new password.\n\nPasswords must be at least 8 characters. 🔐";
        }

        // ── Stats / usage time ─────────────────────────────────────────────────
        if (/\b(stat(s|istic)|usage|time|track|histor)\b/.test(m)) {
            return "The Account tab shows your full stats:\n• Usage time — today, this week, this month, all-time & daily average\n• Total searches & unique categories browsed\n• Most searched category\n• Full recent search history in the Search tab 📊";
        }

        // ── Features overview ──────────────────────────────────────────────────
        if (/\b(feature|what.*site|what.*animegif|about)\b/.test(m)) {
            return `AnimeGIF lets you:\n${KB.features.map(f=>'• '+f).join('\n')}\n\nAll you need is a free account! 🌟`;
        }

        // ── Grid / list view ───────────────────────────────────────────────────
        if (/\b(grid|list|view|layout)\b/.test(m)) {
            return "In the Search section you can switch between Grid view (default) and List view using the 'Grid View' button next to the search bar. Grid shows thumbnails in columns; List shows them in a single row. 🖼️";
        }

        // ── Share / fullscreen ─────────────────────────────────────────────────
        if (/\b(share|fullscreen|download|open|expand)\b/.test(m)) {
            return "Hover over any GIF to reveal two buttons:\n• **Expand** (⤢) — opens the GIF in a new tab for fullscreen view\n• **Share** (↗) — copies the GIF URL to your clipboard or uses your browser's native share sheet 📤";
        }

        // ── Not related ────────────────────────────────────────────────────────
        // Only reject clearly off-topic things (maths, coding, news, etc.)
        if (/\b(weather|news|sport|politic|math|calcul|code|program|recipe|movie|series|manga|novel)\b/.test(m)) {
            return "That topic is outside my knowledge! I'm here to help with AnimeGIF — categories, searching, account management, and site features. What would you like to know? 😊";
        }

        // ── Default fallback (catch-all) ───────────────────────────────────────
        return "I'm not sure about that one! 🤔 Here are some things I can help with:\n• Anime GIF categories (we have " + validCategories.length + "!)\n• How to search or use trending\n• Account signup, login, password reset\n• Site features and stats\n\nFeel free to ask anything about AnimeGIF!";
    }

    // ── Send message ──────────────────────────────────────────────────────────
    function sendAIMessage() {
        const input = document.getElementById('ai-chat-input');
        const text  = input.value.trim();
        if (!text) return;
        input.value = '';
        document.getElementById('ai-chat-send').disabled = true;

        addMessage(text, false);
        const typing = addTyping();

        // Simulate a short thinking delay so it feels natural
        setTimeout(() => {
            typing.remove();
            addMessage(buildReply(text), true);
            document.getElementById('ai-chat-send').disabled = false;
            input.focus();
        }, 600 + Math.random() * 400);
    }

    function toggleChat() {
        const win = document.getElementById('ai-chat-window');
        win.classList.toggle('ai-chat-open');
        if (win.classList.contains('ai-chat-open')) {
            setTimeout(() => document.getElementById('ai-chat-input').focus(), 300);
        }
    }

    function addMessage(text, isBot) {
        const messages = document.getElementById('ai-chat-messages');
        const div = document.createElement('div');
        div.className = 'ai-message ' + (isBot ? 'ai-msg-bot' : 'ai-msg-user');
        // Convert newlines to <br> for formatting
        const formatted = escapeHtml(text).replace(/\n/g, '<br>');
        if (isBot) {
            div.innerHTML = `<div class="ai-msg-avatar"></div><div class="ai-msg-bubble">${formatted}</div>`;
        } else {
            div.innerHTML = `<div class="ai-msg-bubble">${formatted}</div>`;
        }
        messages.appendChild(div);
        messages.scrollTop = messages.scrollHeight;
        return div;
    }

    function addTyping() {
        const messages = document.getElementById('ai-chat-messages');
        const div = document.createElement('div');
        div.className = 'ai-message ai-msg-bot ai-typing-indicator';
        div.innerHTML = `<div class="ai-msg-avatar"></div><div class="ai-msg-bubble"><span></span><span></span><span></span></div>`;
        messages.appendChild(div);
        messages.scrollTop = messages.scrollHeight;
        return div;
    }

    function escapeHtml(str) {
        const d = document.createElement('div');
        d.textContent = str;
        return d.innerHTML;
    }

    // ─── Category & content helpers ──────────────────────────────────────────────
    function attachCategoryTagEvents() {
        document.querySelectorAll('.category-tag').forEach(tag => {
            tag.removeEventListener('click', handleCategoryClick);
            tag.addEventListener('click', handleCategoryClick);
        });
    }

    function handleCategoryClick(e) {
        const tag = e.currentTarget;
        if (!isLoggedIn) { showAuthModal(); return; }
        const category = tag.getAttribute('data-category');
        currentCategory = category;
        updateCurrentCategoryDisplay(category);
        updateTrendingCount(category);
        updateSearchHistory(category);
        const inSearch = document.getElementById('search-section').classList.contains('active');
        if (inSearch) {
            fetchAnimeGifs(category, 'search-gif-grid');
            if (searchInput) searchInput.value = category;
        } else {
            fetchAnimeGifs(category, 'dashboard-gif-grid');
            updateFeaturedCategoryDisplay(category);
        }
    }

    function updateTrendingCount(category) {
        const container = document.getElementById('trending-categories');
        if (!container) return;

        // Step 1: increment the count on the matching tag
        container.querySelectorAll('.category-tag').forEach(tag => {
            if (tag.getAttribute('data-category') === category) {
                const s = tag.querySelector('.search-count');
                if (s) { s.textContent = parseInt(s.textContent || '0') + 1; }
            }
        });

        // Step 2: collect all tags, sort descending by search count, re-insert
        const tags = Array.from(container.querySelectorAll('.category-tag'));
        tags.sort((a, b) => {
            const aCount = parseInt(a.querySelector('.search-count')?.textContent || '0');
            const bCount = parseInt(b.querySelector('.search-count')?.textContent || '0');
            return bCount - aCount;
        });

        // Step 3: re-append in sorted order (DOM moves them, no cloning needed)
        tags.forEach(tag => container.appendChild(tag));

        // Step 4: flash animation on the updated tag
        const updated = container.querySelector(`.category-tag[data-category="${CSS.escape(category)}"]`);
        if (updated) {
            updated.classList.add('trending-bump');
            setTimeout(() => updated.classList.remove('trending-bump'), 400);
        }
    }

    function updateFeaturedCategoryDisplay(category) {
        const el = document.getElementById('current-featured-category');
        if (el) el.textContent = category.charAt(0).toUpperCase() + category.slice(1);
    }

    // FIX: update the "Current Category" widget in the dashboard hero
    function updateCurrentCategoryDisplay(category) {
        const el = document.getElementById('current-category-display');
        if (el) el.textContent = category.charAt(0).toUpperCase() + category.slice(1);
    }

    function refreshFeaturedContent() {
        if (!isLoggedIn) { showAuthModal(); return; }
        const cat = validCategories[Math.floor(Math.random() * validCategories.length)];
        currentCategory = cat;
        updateFeaturedCategoryDisplay(cat);
        updateCurrentCategoryDisplay(cat);
        updateTrendingCount(cat);
        fetchAnimeGifs(cat, 'dashboard-gif-grid');
    }

    // ─── Session timer ────────────────────────────────────────────────────────────
    let sessionSeconds = 0;
    function startSessionTimer() {
        if (!isLoggedIn) return;
        setInterval(() => {
            if (!document.hidden) {
                sessionSeconds++;
                const el = document.getElementById('session-time');
                if (el) el.textContent = formatSessionTime(sessionSeconds);
            }
        }, 1000);
    }
    function formatSessionTime(s) {
        if (s < 60)   return s + 's';
        if (s < 3600) return Math.floor(s/60) + 'm';
        return Math.floor(s/3600) + 'h ' + Math.floor((s%3600)/60) + 'm';
    }

    // ─── Core state & DOM refs ────────────────────────────────────────────────────
    let currentCategory = 'neko';
    let isGridView = true;
    let usageUpdateInterval = null;
    let secondsCounter = 0;
    let currentPage = 1, totalPages = 1, currentResults = [];
    const RESULTS_PER_PAGE = 4;

    const navItems           = document.querySelectorAll('.nav-item');
    const contentSections    = document.querySelectorAll('.content-section');
    const searchInput        = document.getElementById('search-input');
    const searchBtn          = document.getElementById('search-btn');
    const randomBtn          = document.getElementById('random-btn');
    const viewToggle         = document.getElementById('view-toggle');
    const refreshTrendingBtn = document.getElementById('refresh-trending');
    const changePasswordBtn  = document.getElementById('change-password-btn');
    const changePasswordForm = document.getElementById('change-password-form');
    const authModal          = document.getElementById('auth-modal');
    const headerLoginBtn     = document.getElementById('header-login');
    const headerSignupBtn    = document.getElementById('header-signup');
    const accountLoginBtn    = document.getElementById('account-login-btn');
    const accountSignupBtn   = document.getElementById('account-signup-btn');
    const closeModalBtn      = document.getElementById('close-modal');
    const switchToSignupBtn  = document.getElementById('switch-to-signup');
    const switchToLoginBtn   = document.getElementById('switch-to-login');
    const forgotPasswordLink = document.getElementById('forgot-password-link');
    const resetBackToLogin   = document.getElementById('reset-back-to-login');
    const completeBackToLogin= document.getElementById('complete-back-to-login');
    const userProfile        = document.getElementById('user-profile');
    const tryNowBtn          = document.getElementById('try-now-btn');
    const pagination         = document.getElementById('pagination');
    const prevBtn            = document.getElementById('prev-btn');
    const nextBtn            = document.getElementById('next-btn');
    const pageInfo           = document.getElementById('page-info');
    const searchHistoryScroll= document.getElementById('search-history-scroll');
    const passwordNotification = document.getElementById('password-change-notification');
    const refreshFeaturedBtn = document.getElementById('refresh-featured-btn');

    // ─── Init ─────────────────────────────────────────────────────────────────────
    function init() {
        setupNavigation();
        setupEventListeners();
        attachCategoryTagEvents();
        if (isLoggedIn) {
            startUsageTracking();
            startSessionTimer();
            loadDashboardContent();
        }
    }

    function setupNavigation() {
        navItems.forEach(item => {
            item.addEventListener('click', () => {
                const target = item.getAttribute('data-section');
                navItems.forEach(n => n.classList.remove('active'));
                item.classList.add('active');
                contentSections.forEach(s => {
                    s.classList.remove('active');
                    if (s.id === target + '-section') s.classList.add('active');
                });
                if (target === 'dashboard' && isLoggedIn) loadDashboardContent();
            });
        });
    }

    function setupEventListeners() {
        if (searchBtn)  searchBtn.addEventListener('click', handleSearch);
        if (searchInput) searchInput.addEventListener('keypress', e => { if (e.key==='Enter') handleSearch(); });
        if (randomBtn)  randomBtn.addEventListener('click', fetchRandomGifs);
        if (viewToggle) viewToggle.addEventListener('click', toggleViewMode);
        if (refreshTrendingBtn) refreshTrendingBtn.addEventListener('click', refreshTrending);
        if (refreshFeaturedBtn) refreshFeaturedBtn.addEventListener('click', refreshFeaturedContent);
        if (changePasswordBtn)  changePasswordBtn.addEventListener('click', () => changePasswordForm.classList.toggle('active'));
        if (changePasswordForm) changePasswordForm.addEventListener('submit', handleChangePassword);

        // FIX: login btn shows login form; signup btn shows signup form
        if (headerLoginBtn)   headerLoginBtn.addEventListener('click', () => { showLoginForm();  if(authModal) authModal.classList.remove('hidden'); });
        if (headerSignupBtn)  headerSignupBtn.addEventListener('click', () => { showSignupForm(); if(authModal) authModal.classList.remove('hidden'); });
        if (accountLoginBtn)  accountLoginBtn.addEventListener('click',  () => { showLoginForm();  if(authModal) authModal.classList.remove('hidden'); });
        if (accountSignupBtn) accountSignupBtn.addEventListener('click', () => { showSignupForm(); if(authModal) authModal.classList.remove('hidden'); });

        if (closeModalBtn)      closeModalBtn.addEventListener('click', hideAuthModal);
        if (switchToSignupBtn)  switchToSignupBtn.addEventListener('click', showSignupForm);
        if (switchToLoginBtn)   switchToLoginBtn.addEventListener('click', showLoginForm);
        if (forgotPasswordLink) forgotPasswordLink.addEventListener('click', showResetForm);
        if (resetBackToLogin)   resetBackToLogin.addEventListener('click', showLoginForm);
        if (completeBackToLogin) completeBackToLogin.addEventListener('click', () => window.location.reload());

        if (userProfile) {
            userProfile.addEventListener('click', e => { e.stopPropagation(); userProfile.classList.toggle('active'); });
            document.addEventListener('click', () => userProfile.classList.remove('active'));
        }

        if (tryNowBtn) tryNowBtn.addEventListener('click', () => {
            document.querySelector('[data-section="search"]').click();
            if (searchInput) searchInput.focus();
        });

        if (prevBtn) prevBtn.addEventListener('click', () => { if (currentPage>1){ currentPage--; displayCurrentPage(); }});
        if (nextBtn) nextBtn.addEventListener('click', () => { if (currentPage<totalPages){ currentPage++; displayCurrentPage(); }});

        if (authModal) authModal.addEventListener('click', e => { if (e.target===authModal) hideAuthModal(); });

        if (searchHistoryScroll) {
            searchHistoryScroll.addEventListener('click', e => {
                const item = e.target.closest('.search-history-item');
                if (item && isLoggedIn) {
                    const kw = item.getAttribute('data-keyword');
                    currentCategory = kw;
                    if (searchInput) searchInput.value = kw;
                    fetchAnimeGifs(kw, 'search-gif-grid');
                    updateSearchHistory(kw);
                }
            });
        }

        // AI chat
        const aiBtn    = document.getElementById('ai-chat-btn');
        const aiClose  = document.getElementById('ai-chat-close');
        const aiSend   = document.getElementById('ai-chat-send');
        const aiInput  = document.getElementById('ai-chat-input');
        const aiWindow = document.getElementById('ai-chat-window');

        if (aiBtn)   aiBtn.addEventListener('click', toggleChat);
        if (aiClose) aiClose.addEventListener('click', () => aiWindow.classList.remove('ai-chat-open'));
        if (aiSend)  aiSend.addEventListener('click', sendAIMessage);
        if (aiInput) aiInput.addEventListener('keypress', e => { if(e.key==='Enter') sendAIMessage(); });
        document.addEventListener('click', e => {
            if (aiWindow && !aiWindow.contains(e.target) && aiBtn && !aiBtn.contains(e.target)) {
                aiWindow.classList.remove('ai-chat-open');
            }
        });
    }

    // ─── Auth modal helpers ───────────────────────────────────────────────────────
    function showAuthModal() { if (authModal) { showLoginForm(); authModal.classList.remove('hidden'); } }
    function hideAuthModal() { if (authModal) authModal.classList.add('hidden'); }

    function showLoginForm() {
        document.getElementById('login-form')?.classList.remove('hidden');
        document.getElementById('signup-form')?.classList.add('hidden');
        document.getElementById('reset-request-form')?.classList.add('hidden');
        document.getElementById('otp-verify-form')?.classList.add('hidden');
        document.getElementById('new-password-form')?.classList.add('hidden');
        if (document.getElementById('auth-title'))    document.getElementById('auth-title').textContent    = 'Welcome Back';
        if (document.getElementById('auth-subtitle')) document.getElementById('auth-subtitle').textContent = 'Log in to your account';
    }

    function showSignupForm() {
        document.getElementById('login-form')?.classList.add('hidden');
        document.getElementById('signup-form')?.classList.remove('hidden');
        document.getElementById('reset-request-form')?.classList.add('hidden');
        document.getElementById('otp-verify-form')?.classList.add('hidden');
        document.getElementById('new-password-form')?.classList.add('hidden');
        if (document.getElementById('auth-title'))    document.getElementById('auth-title').textContent    = 'Join AnimeGIF';
        if (document.getElementById('auth-subtitle')) document.getElementById('auth-subtitle').textContent = 'Create your account to get started';
    }

    function showResetForm() {
        document.getElementById('login-form')?.classList.add('hidden');
        document.getElementById('signup-form')?.classList.add('hidden');
        document.getElementById('reset-request-form')?.classList.remove('hidden');
        document.getElementById('otp-verify-form')?.classList.add('hidden');
        document.getElementById('new-password-form')?.classList.add('hidden');
        if (document.getElementById('auth-title'))    document.getElementById('auth-title').textContent    = 'Reset Password';
        if (document.getElementById('auth-subtitle')) document.getElementById('auth-subtitle').textContent = 'Enter your email to receive OTP';
    }

    // ─── Search & GIF functions ───────────────────────────────────────────────────
    function handleSearch() {
        if (!isLoggedIn) { showAuthModal(); return; }
        const term = searchInput.value.trim().toLowerCase();
        if (!term) { fetchAnimeGifs(currentCategory, 'search-gif-grid'); return; }
        if (!validCategories.includes(term)) {
            showApiError(`"${term}" is not a valid category. Try: ${validCategories.slice(0,6).join(', ')}`, 'search-gif-grid');
            return;
        }
        currentCategory = term;
        updateCurrentCategoryDisplay(term);
        updateTrendingCount(term);
        updateSearchHistory(term);
        fetchAnimeGifs(term, 'search-gif-grid');
    }

    function fetchRandomGifs() {
        const cat = validCategories[Math.floor(Math.random() * validCategories.length)];
        currentCategory = cat;
        updateCurrentCategoryDisplay(cat);
        updateTrendingCount(cat);
        updateSearchHistory(cat);
        if (searchInput) searchInput.value = '';
        fetchAnimeGifs(cat, 'search-gif-grid');
    }

    function toggleViewMode() {
        if (!document.getElementById('search-section').classList.contains('active')) return;
        isGridView = !isGridView;
        const grid = document.getElementById('search-gif-grid');
        if (grid) {
            if (isGridView) { grid.classList.remove('list-view'); viewToggle.innerHTML = '<i class="fas fa-th"></i> Grid View'; }
            else            { grid.classList.add('list-view');    viewToggle.innerHTML = '<i class="fas fa-list"></i> List View'; }
        }
    }

    function loadDashboardContent() { fetchAnimeGifs('neko', 'dashboard-gif-grid'); }

    async function fetchAnimeGifs(category, gridId) {
        const grid = document.getElementById(gridId);
        if (!grid) return;
        grid.innerHTML = `<div class="loading"><div class="loading-spinner"></div>Loading ${category} content...</div>`;
        if (gridId === 'search-gif-grid') { currentPage = 1; if (pagination) pagination.style.display = 'none'; }

        try {
            const res = await fetch(`${API_BASE_URL}/${category}?amount=20`, {
                headers: { 'User-Agent': 'AnimeGIF/1.0', 'Accept': 'application/json' }
            });
            if (!res.ok) throw new Error(`API ${res.status}`);
            const data = await res.json();
            if (data?.results?.length) {
                if (gridId === 'search-gif-grid') {
                    currentResults = data.results;
                    totalPages = Math.ceil(currentResults.length / RESULTS_PER_PAGE);
                    displayCurrentPage();
                    if (totalPages > 1 && pagination) { pagination.style.display = 'flex'; updatePaginationButtons(); }
                } else {
                    displayGifs(data.results.slice(0, 8), gridId);
                }
            } else { showApiError(`No results for "${category}"`, gridId); }
        } catch (e) { showApiError(`Failed to load "${category}". ${e.message}`, gridId); }
    }

    function displayCurrentPage() {
        const start = (currentPage-1) * RESULTS_PER_PAGE;
        displayGifs(currentResults.slice(start, start + RESULTS_PER_PAGE), 'search-gif-grid');
        updatePaginationInfo(); updatePaginationButtons();
    }
    function updatePaginationInfo() { if (pageInfo) pageInfo.textContent = `Page ${currentPage} of ${totalPages}`; }
    function updatePaginationButtons() { if(prevBtn) prevBtn.disabled = currentPage<=1; if(nextBtn) nextBtn.disabled = currentPage>=totalPages; }

    function displayGifs(gifs, gridId) {
        const grid = document.getElementById(gridId);
        if (!grid) return;
        grid.innerHTML = '';
        if (!gifs?.length) { grid.innerHTML = '<div class="no-results">No GIFs found</div>'; return; }
        gifs.forEach(gif => {
            const url  = gif.url || gif.image_url;
            const name = gif.anime_name || gif.title || 'Anime Content';
            if (!url) return;
            const card = document.createElement('div');
            card.className = 'gif-card';
            card.innerHTML = `
                <img src="${url}" alt="${escapeHtml(name)}" class="gif-img" loading="lazy"
                     onerror="this.src='https://via.placeholder.com/300x200?text=Not+Found'">
                <div class="gif-title">${escapeHtml(name)}</div>
                <div class="gif-overlay"><div class="gif-actions">
                    <button class="gif-action-btn view-gif" title="View Fullscreen"><i class="fas fa-expand"></i></button>
                    <button class="gif-action-btn share-gif" title="Share"><i class="fas fa-share"></i></button>
                </div></div>`;
            card.querySelector('.view-gif').addEventListener('click', e => { e.stopPropagation(); openFullscreen(url); });
            card.querySelector('.share-gif').addEventListener('click', e => { e.stopPropagation(); shareContent(url); });
            card.addEventListener('click', () => openFullscreen(url));
            grid.appendChild(card);
        });
    }

    function showApiError(msg, gridId) {
        const grid = document.getElementById(gridId);
        if (grid) grid.innerHTML = `<div class="api-error"><i class="fas fa-exclamation-triangle"></i><h3>${msg}</h3><p>Try: ${validCategories.slice(0,8).join(', ')}</p></div>`;
    }

    function openFullscreen(url) { window.open(url, '_blank'); }
    function shareContent(url) {
        if (navigator.share) { navigator.share({ title: 'Check out this anime GIF!', url }); }
        else { navigator.clipboard.writeText(url).then(() => showMessage('URL copied!', 'success')); }
    }

    // ─── Search history (server sync) ────────────────────────────────────────────
    function updateSearchHistory(keyword) {
        const fd = new FormData();
        fd.append('keyword', keyword); fd.append('csrf_token', csrfToken);
        fetch(window.location.href, { method:'POST', body:fd })
            .then(r => r.json())
            .then(d => {
                if (d.success) {
                    updateSearchHistoryUI(d.search_history);
                    updateSearchStatsUI(d.search_stats);
                    // Re-render trending from server (authoritative sorted order)
                    if (d.trending_html) {
                        const container = document.getElementById('trending-categories');
                        if (container) {
                            container.innerHTML = d.trending_html;
                            attachCategoryTagEvents();
                        }
                    }
                }
            })
            .catch(() => {});
    }

    function updateSearchHistoryUI(history) {
        if (!searchHistoryScroll) return;
        searchHistoryScroll.innerHTML = '';
        history.forEach(s => {
            const div = document.createElement('div');
            div.className = 'search-history-item';
            div.setAttribute('data-keyword', s.keyword);
            div.innerHTML = `<div class="search-history-keyword">${ucfirst(s.keyword)}</div><div class="search-history-count">${s.search_count} search${s.search_count>1?'es':''}</div>`;
            searchHistoryScroll.appendChild(div);
        });
    }

    function updateSearchStatsUI(stats) {
        const set = (id, val) => { const el = document.getElementById(id); if(el) el.textContent = val; };
        set('total-searches-value',     stats.total_searches);
        set('unique-categories-value',  stats.unique_categories);
        set('account-total-searches',   stats.total_searches);
        set('account-unique-categories',stats.unique_categories);
        set('account-most-searched',    stats.most_searched);
    }

    function ucfirst(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

    // ─── Change password ──────────────────────────────────────────────────────────
    function handleChangePassword(e) {
        e.preventDefault();
        const fd = new FormData(changePasswordForm);
        fd.append('change_password','1'); fd.append('csrf_token', csrfToken);
        const btn = document.getElementById('change-password-submit');
        const orig = btn.innerHTML;
        btn.disabled = true; btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Updating...';
        fetch(window.location.href, { method:'POST', body:fd })
            .then(r => r.json())
            .then(d => {
                showPasswordNotification(d.message, d.success ? 'success' : 'error');
                if (d.success) { changePasswordForm.reset(); changePasswordForm.classList.remove('active'); }
            })
            .catch(() => showPasswordNotification('An error occurred.', 'error'))
            .finally(() => { btn.disabled = false; btn.innerHTML = orig; });
    }

    function showPasswordNotification(msg, type) {
        if (!passwordNotification) return;
        passwordNotification.innerHTML = `<i class="fas ${type==='success'?'fa-check-circle':'fa-exclamation-circle'}"></i><span>${msg}</span>`;
        passwordNotification.className = `password-notification ${type}`;
        passwordNotification.style.display = 'flex';
        setTimeout(() => {
            passwordNotification.style.animation = 'fadeOut 0.3s ease-out forwards';
            setTimeout(() => { passwordNotification.style.display='none'; passwordNotification.style.animation=''; }, 300);
        }, 5000);
    }

    function showMessage(msg, type) {
        const t = document.createElement('div');
        t.className = `message ${type}-message`;
        t.textContent = msg;
        Object.assign(t.style, { position:'fixed', top:'20px', right:'20px', zIndex:'3000', maxWidth:'300px' });
        document.body.appendChild(t);
        setTimeout(() => t.remove(), 5000);
    }

    // ─── Trending refresh ─────────────────────────────────────────────────────────
    function refreshTrending() {
        if (refreshTrendingBtn) {
            refreshTrendingBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Updating...';
            refreshTrendingBtn.disabled = true;
            window.location.href = '?refresh_trending=true';
        }
    }

    // ─── Usage tracking ───────────────────────────────────────────────────────────
    function startUsageTracking() {
        usageUpdateInterval = setInterval(() => {
            if (!document.hidden) {
                secondsCounter++;
                if (secondsCounter % 30 === 0) {
                    const fd = new FormData();
                    fd.append('update_usage','1'); fd.append('seconds','30'); fd.append('csrf_token', csrfToken);
                    fetch(window.location.href, { method:'POST', body:fd }).catch(()=>{});
                }
            }
        }, 1000);
    }

    document.addEventListener('visibilitychange', () => {
        if (document.hidden) { if (usageUpdateInterval) { clearInterval(usageUpdateInterval); usageUpdateInterval = null; } }
        else { if (!usageUpdateInterval && isLoggedIn) startUsageTracking(); }
    });

    init();
    </script>
</body>
</html>