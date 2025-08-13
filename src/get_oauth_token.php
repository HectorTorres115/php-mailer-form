<?php

/**
 * PHPMailer - PHP email creation and transport class.
 * PHP Version 5.5
 * @package PHPMailer
 * @see https://github.com/PHPMailer/PHPMailer/ The PHPMailer GitHub project
 * @author Marcus Bointon (Synchro/coolbru) <phpmailer@synchromedia.co.uk>
 * @author Jim Jagielski (jimjag) <jimjag@gmail.com>
 * @author Andy Prevost (codeworxtech) <codeworxtech@users.sourceforge.net>
 * @author Brent R. Matzelle (original founder)
 * @copyright 2012 - 2020 Marcus Bointon
 * @copyright 2010 - 2012 Jim Jagielski
 * @copyright 2004 - 2009 Andy Prevost
 * @license https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html GNU Lesser General Public License
 * @note This program is distributed in the hope that it will be useful - WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.
 */

// Requerimos el autoloader de Composer para cargar las dependencias.
require __DIR__ . '/../vendor/autoload.php';

// Iniciamos la sesión para almacenar el estado y el token temporalmente.
session_start();

use League\OAuth2\Client\Provider\Google;

function storeRefreshToken($jsonFilePath, $refreshToken){
    $credentials = getCredentials($jsonFilePath);

    // If there was an error getting credentials, return the error message.
    if (!is_array($credentials)) {
        return $credentials;
    }

    // Add or update the refresh token in the credentials array
    $credentials['web']['refresh_token'] = $refreshToken;

    // Encode the updated array back into JSON format
    $updatedJsonContent = json_encode($credentials, JSON_PRETTY_PRINT);

    if ($updatedJsonContent === false) {
        return "Error: Failed to encode JSON.";
    }

    // Write the updated JSON content back to the file
    if (file_put_contents($jsonFilePath, $updatedJsonContent) === false) {
        return "Error: Failed to write to the credentials.json file.";
    }

    return true;
}

/**
 * Función que maneja el flujo de OAuth2 para diferentes proveedores.
 * Redirige al usuario para autenticarse y, al regresar, obtiene y retorna el refresh token.
 *
 * @param string $providerName El nombre del proveedor (ej. 'Google', 'Yahoo').
 * @param string $clientId El ID del cliente de la aplicación.
 * @param string $clientSecret El secreto del cliente de la aplicación.
 * @param string $redirectUri La URL de redirección.
 * @param string $tenantId (Opcional) El ID del inquilino para Azure.
 * @return string|null Retorna el refresh token si la autenticación es exitosa; de lo contrario, el script se detiene.
 */
function handleOAuthRedirect($providerName, $clientId, $clientSecret, $redirectUri, $tenantId = null)
{
    // Definimos los parámetros base para el proveedor.
    $params = [
        'clientId' => $clientId,
        'clientSecret' => $clientSecret,
        'redirectUri' => $redirectUri,
    ];
    $options = [];
    $provider = null;

    // Se elige la clase de proveedor y los permisos (scopes) basados en el proveedor.
    switch ($providerName) {
        case 'Google':
            $provider = new Google($params);
            // El 'access_type' => 'offline' es CRUCIAL para obtener un refresh token.
            // Se debe pasar al método getAuthorizationUrl().
            $options = [
                'scope' => ['https://mail.google.com/'],
                'access_type' => 'offline',
                'prompt' => 'consent'
            ];
            break;
        default:
            exit('Error: Proveedor de OAuth no soportado.');
    }

    if (!isset($_GET['code'])) {
        // PASO 1: Si no hay un código de autorización, redirigimos al usuario.
        $authUrl = $provider->getAuthorizationUrl($options);
        $_SESSION['oauth2state'] = $provider->getState();
        header('Location: ' . $authUrl);
        exit;
    } elseif (empty($_GET['state']) || ($_GET['state'] !== $_SESSION['oauth2state'])) {
        // MANEJO DE ERROR: Validamos el estado para evitar ataques CSRF.
        unset($_SESSION['oauth2state']);
        exit('Error: Estado de sesión inválido.');
    } else {
        // PASO 2: Si el usuario regresa con el código, obtenemos el token.
        unset($_SESSION['oauth2state']);
        try {
            $token = $provider->getAccessToken(
                'authorization_code',
                ['code' => $_GET['code']]
            );

            $refreshToken = $token->getRefreshToken();
            $credentialsFilePath = __DIR__ . '/credentials.json';
            
            // Verificamos si se obtuvo un refresh token antes de guardarlo
            if ($refreshToken) {
                storeRefreshToken($credentialsFilePath, $refreshToken);
                // echo "¡Refresh token guardado exitosamente!";
            } else {
                // Si no se obtuvo, lo reportamos.
                echo "Error: No se obtuvo un refresh token. Asegúrate de que el parámetro 'access_type' => 'offline' está correctamente configurado y has re-autenticado con Google.";
            }
            
            // Para debug, puedes descomentar la siguiente línea:
            // var_dump($token);
            
            // Retorna el refresh token para uso posterior en el script si es necesario
            return $refreshToken;
        } catch (Exception $e) {
            exit('Error al obtener el token: ' . $e->getMessage());
        }
    }
}
