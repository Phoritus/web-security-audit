<?php
// Installs Drupal with an SQLite database, so that its real front page can be scanned.
define('DRUPAL_ROOT', '/var/www/html');
define('MAINTENANCE_MODE', 'install');
chdir(DRUPAL_ROOT);
$_SERVER['HTTP_HOST'] = 'localhost:3001';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['SCRIPT_NAME'] = '/index.php';
require_once DRUPAL_ROOT . '/includes/install.core.inc';
$password = bin2hex(random_bytes(16));
install_drupal([
    'interactive' => false,
    'parameters' => ['profile' => 'standard', 'locale' => 'en'],
    'forms' => [
        'install_settings_form' => [
            'driver' => 'sqlite',
            'sqlite' => ['database' => 'sites/default/files/.ht.sqlite'],
            'op' => 'Save and continue',
        ],
        'install_configure_form' => [
            'site_name' => 'Practice site',
            'site_mail' => 'site@example.com',
            'account' => [
                'name' => 'admin',
                'mail' => 'admin@example.com',
                'pass' => ['pass1' => $password, 'pass2' => $password],
            ],
            'update_status_module' => [1 => false, 2 => false],
            'clean_url' => true,
            'op' => 'Save and continue',
        ],
    ],
]);
echo "Drupal is installed\n";
