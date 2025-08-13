<?php
use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;
use PHPMailer\PHPMailer\OAuth;
use League\OAuth2\Client\Provider\Google;

require __DIR__ . '/../vendor/autoload.php';
require 'get_oauth_token.php';

function getCredentials($jsonFilePath) {
    if (!file_exists($jsonFilePath)) {
        return "Error: The file credentials.json was not found at the specified path.";
    }

    $jsonContent = file_get_contents($jsonFilePath);
    $credentials = json_decode($jsonContent, true);

    if (json_last_error() !== JSON_ERROR_NONE) {
        return "Error: The JSON file has an invalid format. Details: " . json_last_error_msg();
    }

    return $credentials;
}

function logError($message) {
    $log_file = __DIR__ . '/logs/php_errors.log';
    echo $log_file;
    $timestamp = date('Y-m-d H:i:s');
    $log_message = "[$timestamp] ERROR: " . $message . PHP_EOL;

    file_put_contents($log_file, $log_message, FILE_APPEND);
}

function sendEmail($destinatario, $asunto, $mensaje) {
    $mail = new PHPMailer(true);

    $credentialsFilePath = __DIR__ . '/credentials.json';
    $appCredentials = getCredentials($credentialsFilePath);

    if (!is_array($appCredentials)) {
        logError("Failed to load credentials: " . $appCredentials);
        return false;
    }

    $myClientId = $appCredentials['web']['client_id'];
    $myClientSecret = $appCredentials['web']['client_secret'];
    $myRefreshToken = $appCredentials['web']['refresh_token'];

    try {
        // Aquí es donde se inicia el flujo OAuth.
        if($myRefreshToken){
            echo 'Si tiene valor guardado';
        } else {
            echo 'No tiene valor guardado';
            $refreshToken = handleOAuthRedirect(
                'Google', 
                $myClientId, 
                $myClientSecret, 
                'http://localhost:8090/htdocsfolder/src/process_form.php'
            );
            $myRefreshToken = $refreshToken;
        }

        $mail = new PHPMailer(true);
        $mail->isSMTP();
        $mail->Host       = 'smtp.gmail.com'; // Usamos el host de Gmail para OAuth
        $mail->Port       = 587;
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->SMTPAuth   = true;
        $mail->AuthType   = 'XOAUTH2';
        $mail->SMTPDebug  = 0; // Nivel de depuración para ver la conexión

        // Configura la autenticación OAuth2
        $provider = new Google([
            'clientId'     => $myClientId,
            'clientSecret' => $myClientSecret
        ]);

        $mail->setOAuth(new OAuth([
            'provider'     => $provider,
            'clientId'     => $myClientId,
            'clientSecret' => $myClientSecret,
            'refreshToken' => $myRefreshToken,
            'userName'     => 'your-email@gmail.com',
        ]));
        
        // Inicia la conexión y envía un correo de prueba
        $mail->setFrom('your-email@gmail.com', 'Correo prueba PHPMailer');
        $mail->addAddress($destinatario, 'Destinatario de Prueba');
        $mail->Subject = $asunto . date('Y-m-d H:i:s');
        $mail->Body    = $mensaje;
        
        $mail->send();
        header('Location: http://localhost:8090/htdocsfolder/public');
        exit();

        return true;
    } catch (Exception $e) {
        logError("Error sending email to " . $destinatario . ": " . $e->getMessage());
        return false;
    }
}

if (isset($_GET['code']) && isset($_GET['state']) && $_GET['state'] === $_SESSION['oauth2state']) {
    try {        
        $credentialsFilePath = __DIR__ . '/credentials.json';
        $appCredentials = getCredentials($credentialsFilePath);
        $myClientId = $appCredentials['web']['client_id'];
        $myClientSecret = $appCredentials['web']['client_secret'];

        handleOAuthRedirect(
            'Google', 
            $myClientId, 
            $myClientSecret, 
            'http://localhost:8090/htdocsfolder/src/process_form.php'
        );
        header('Location: http://localhost:8090/htdocsfolder/public');

    } catch (Exception $e) {
        logError("Error obtaining OAuth token: " . $e->getMessage());
        echo "An error occurred during authentication. Please try again.";
    }
}
// Ahora, verificamos si los datos del formulario se han enviado.
// Esta es la lógica que se ejecutará en el primer acceso POST.
elseif ($_SERVER["REQUEST_METHOD"] == "POST") {
    $destinatario = $_POST['destinatario'];
    $asunto = $_POST['asunto'];
    $mensaje = $_POST['mensaje'];

    // Llama a la función de envío de correo
    if (sendEmail($destinatario, $asunto, $mensaje)) {
        echo "Correo enviado con éxito.";
    } else {
        echo "Error al enviar el correo.";
    }
}
?>