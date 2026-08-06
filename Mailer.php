<?php

declare(strict_types=1);

namespace CodeX\Mail;

use InvalidArgumentException;
use Random\RandomException;
use RuntimeException;

/**
 * SMTP-клиент для отправки электронной почты.
 * Спроектирован с учетом требований безопасности (RFC 5321/5322) и оптимизирован для PHP 8.5.
 */
class Mailer
{
    private string $host;
    private int $port;
    private string $username;
    private string $password;
    private string $secure;
    private int $timeout;

    /** @var resource|false|null */
    private mixed $socket = null;
    private array $log = [];

    private string $from = '';
    private string $fromName = '';
    private array $to = [];
    private array $cc = [];
    private array $bcc = [];
    private string $subject = '';
    private string $textBody = '';
    private string $htmlBody = '';
    private array $attachments = [];
    private array $headers = [];
    private string $charset = 'UTF-8';

    public function __construct(
        string $host,
        int $port = 587,
        string $username = '',
        string $password = '',
        string $secure = 'tls',
        int $timeout = 30
    ) {
        $this->host = $host;
        $this->port = $port;
        $this->username = $username;
        $this->password = $password;
        $this->secure = $secure;
        $this->timeout = $timeout;
    }

    public function setFrom(string $email, string $name = ''): self
    {
        $this->validateEmail($email);
        $this->from = $email;
        $this->fromName = $this->sanitizeHeader($name);
        return $this;
    }

    public function addTo(string $email, string $name = ''): self
    {
        $this->validateEmail($email);
        $this->to[] = ['email' => $email, 'name' => $this->sanitizeHeader($name)];
        return $this;
    }

    public function addCc(string $email, string $name = ''): self
    {
        $this->validateEmail($email);
        $this->cc[] = ['email' => $email, 'name' => $this->sanitizeHeader($name)];
        return $this;
    }

    public function addBcc(string $email, string $name = ''): self
    {
        $this->validateEmail($email);
        $this->bcc[] = ['email' => $email, 'name' => $this->sanitizeHeader($name)];
        return $this;
    }

    public function setSubject(string $subject): self
    {
        $this->subject = $this->sanitizeHeader($subject);
        return $this;
    }

    public function setTextBody(string $text): self
    {
        $this->textBody = $text;
        return $this;
    }

    public function setHtmlBody(string $html): self
    {
        $this->htmlBody = $html;
        return $this;
    }

    public function addAttachment(string $filePath, string $name = '', string $mime = ''): self
    {
        if (!file_exists($filePath)) {
            throw new InvalidArgumentException('Файл не найден: ' . $filePath);
        }

        $name = $name !== '' ? $this->sanitizeHeader($name) : basename($filePath);

        if ($mime === '') {
            $detectedMime = mime_content_type($filePath);
            $mime = $detectedMime !== false ? $detectedMime : 'application/octet-stream';
        }

        $this->attachments[] = [
            'path' => $filePath,
            'name' => $name,
            'mime' => $mime,
        ];

        return $this;
    }

    public function addHeader(string $name, string $value): self
    {
        $this->headers[$this->sanitizeHeader($name)] = $this->sanitizeHeader($value);
        return $this;
    }

    /**
     * Отправляет сформированное письмо.
     * Атрибут #[\NoDiscard] (PHP 8.5) гарантирует, что результат или исключение будут обработаны.
     *
     * @throws RandomException
     */
    #[\NoDiscard]
    public function send(): bool
    {
        try {
            $this->connect();
            $this->authenticate();
            $this->sendMail();
            $this->quit();
            return true;
        } catch (RuntimeException $e) {
            $this->log[] = 'ERROR: ' . $e->getMessage();
            throw new RuntimeException('Ошибка отправки письма: ' . $e->getMessage());
        } finally {
            $this->disconnect();
        }
    }

    private function connect(): void
    {
        $host = $this->secure === 'ssl' ? 'ssl://' . $this->host : $this->host;

        $this->socket = fsockopen($host, $this->port, $errno, $errstr, $this->timeout);
        if ($this->socket === false) {
            throw new RuntimeException('Не удалось подключиться: ' . $errstr . ' (' . $errno . ')');
        }

        stream_set_timeout($this->socket, $this->timeout);
        $this->getResponse();

        $this->sendCommand('EHLO ' . $this->getHostname());

        if ($this->secure === 'tls') {
            $this->sendCommand('STARTTLS');

            // Явное указание современных протоколов TLS 1.2 и 1.3 для защиты от даунгрейд-атак
            $crypto_method = STREAM_CRYPTO_METHOD_TLS_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
                $crypto_method |= STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            }
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $crypto_method |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }

            if (!stream_socket_enable_crypto($this->socket, true, $crypto_method)) {
                throw new RuntimeException('Не удалось включить TLS-шифрование');
            }
            $this->sendCommand('EHLO ' . $this->getHostname());
        }
    }

    private function getResponse(): void
    {
        if (!is_resource($this->socket)) {
            throw new RuntimeException('Сокет недоступен для чтения ответа');
        }

        $response = '';
        $line = '';

        // Явная проверка на false для корректной обработки тайм-аутов и разрывов соединения
        while (($line = fgets($this->socket, 1024)) !== false) {
            $response .= $line;
            if (strlen($line) >= 4 && $line[3] === ' ') {
                break;
            }
        }

        if ($line === false && $response === '') {
            throw new RuntimeException('Соединение разорвано сервером или истек тайм-аут чтения');
        }

        $this->log[] = '< ' . trim($response);

        if (preg_match('/^[45]\d\d/', $response)) {
            throw new RuntimeException('SMTP ошибка: ' . trim($response));
        }
    }

    private function sendCommand(string $command): void
    {
        if (!is_resource($this->socket)) {
            throw new RuntimeException('Сокет недоступен для отправки команды');
        }

        fwrite($this->socket, $command . "\r\n");
        $this->log[] = '> ' . $command;
        $this->getResponse();
    }

    private function getHostname(): string
    {
        $hostname = function_exists('gethostname') ? gethostname() : false;
        return $hostname !== false ? $hostname : 'localhost';
    }

    private function authenticate(): void
    {
        if ($this->username === '' || $this->password === '') {
            return;
        }

        $this->sendCommand('AUTH LOGIN');
        $this->sendCommand(base64_encode($this->username));
        $this->sendCommand(base64_encode($this->password));
    }

    /**
     * @throws RandomException
     */
    private function sendMail(): void
    {
        $allRecipients = array_merge($this->to, $this->cc, $this->bcc);
        if (empty($allRecipients)) {
            throw new RuntimeException('Не указано ни одного получателя');
        }

        $this->sendCommand('MAIL FROM: <' . $this->from . '>');

        foreach ($allRecipients as $recipient) {
            $this->sendCommand('RCPT TO: <' . $recipient['email'] . '>');
        }

        $this->sendCommand('DATA');
        if (!is_resource($this->socket)) {
            throw new RuntimeException('Сокет недоступен для отправки данных письма');
        }

        $message = $this->buildMessage();

        // Dot-stuffing: экранирование точек в начале строк согласно RFC 5321
        $message = preg_replace('/^(\.)/m', '..$1', $message);

        fwrite($this->socket, $message . "\r\n.\r\n");
        $this->getResponse();
    }

    /**
     * @throws RandomException
     */
    private function buildMessage(): string
    {
        $eol = "\r\n";
        $mixedBoundary = bin2hex(random_bytes(16));
        $altBoundary = bin2hex(random_bytes(16));

        // Извлечение домена из адреса отправителя для корректного Message-ID (RFC 5322)
        $domain = substr(strrchr($this->from, '@'), 1);
        $hostname = ($domain !== false && $domain !== '') ? $domain : $this->getHostname();

        $headers = [
            'Date: ' . date('r'),
            'Message-ID: <' . bin2hex(random_bytes(16)) . '@' . $hostname . '>',
        ];

        $from = $this->from;
        if ($this->fromName !== '') {
            $from = $this->encodeHeader($this->fromName) . ' <' . $from . '>';
        }
        $headers[] = 'From: ' . $from;

        if (!empty($this->to)) {
            $headers[] = 'To: ' . implode(', ', array_map(fn($r) => $this->formatRecipient($r), $this->to));
        }
        if (!empty($this->cc)) {
            $headers[] = 'Cc: ' . implode(', ', array_map(fn($r) => $this->formatRecipient($r), $this->cc));
        }

        $headers[] = 'Subject: ' . $this->encodeHeader($this->subject !== '' ? $this->subject : '(без темы)');
        $headers[] = 'MIME-Version: 1.0';
        $headers[] = !empty($this->attachments)
            ? 'Content-Type: multipart/mixed; boundary="' . $mixedBoundary . '"'
            : 'Content-Type: multipart/alternative; boundary="' . $altBoundary . '"';
        $headers[] = 'X-Mailer: CodeX Mailer/1.0 (PHP 8.5)';

        foreach ($this->headers as $name => $value) {
            $headers[] = $name . ': ' . $value;
        }

        $body = [];
        $hasText = $this->textBody !== '';
        $hasHtml = $this->htmlBody !== '';

        if (!empty($this->attachments)) {
            $body[] = '--' . $mixedBoundary;
            $body[] = 'Content-Type: multipart/alternative; boundary="' . $altBoundary . '"';
            $body[] = '';
            $body[] = $this->buildAlternativePart($altBoundary, $hasText, $hasHtml);
            $body[] = '';

            foreach ($this->attachments as $attachment) {
                $body[] = '--' . $mixedBoundary;
                $body[] = 'Content-Type: ' . $attachment['mime'] . '; name="' . $attachment['name'] . '"';
                $body[] = 'Content-Disposition: attachment; filename="' . $attachment['name'] . '"';
                $body[] = 'Content-Transfer-Encoding: base64';
                $body[] = '';
                // Потоковое кодирование для экономии памяти (вместо загрузки файла целиком)
                $body[] = $this->streamBase64Encode($attachment['path']);
            }

            $body[] = '--' . $mixedBoundary . '--';
        } else {
            $body[] = $this->buildAlternativePart($altBoundary, $hasText, $hasHtml);
            $body[] = '--' . $altBoundary . '--';
        }

        return implode($eol, $headers) . $eol . $eol . implode($eol, $body);
    }

    /**
     * Потоковое чтение и кодирование файла в Base64.
     * Предотвращает исчерпание memory_limit при отправке крупных вложений.
     */
    private function streamBase64Encode(string $filePath): string
    {
        $handle = fopen($filePath, 'rb');
        if ($handle === false) {
            throw new RuntimeException('Не удалось открыть файл для чтения: ' . $filePath);
        }

        $result = '';
        // Чтение чанками по 57 байт дает ровно 76 символов Base64 (стандарт MIME)
        while (!feof($handle)) {
            $chunk = fread($handle, 57);
            if ($chunk !== '' && $chunk !== false) {
                $result .= chunk_split(base64_encode($chunk));
            }
        }
        fclose($handle);

        return $result;
    }

    private function encodeHeader(string $string): string
    {
        if (preg_match('/[^\x20-\x7E]/', $string)) {
            return '=?' . $this->charset . '?B?' . base64_encode($string) . '?=';
        }
        return $string;
    }

    private function formatRecipient(array $recipient): string
    {
        if ($recipient['name'] !== '') {
            return $this->encodeHeader($recipient['name']) . ' <' . $recipient['email'] . '>';
        }
        return $recipient['email'];
    }

    private function buildAlternativePart(string $altBoundary, bool $hasText, bool $hasHtml): string
    {
        $eol = "\r\n";
        $parts = [];

        if ($hasText) {
            $parts[] = '--' . $altBoundary;
            $parts[] = 'Content-Type: text/plain; charset=' . $this->charset;
            $parts[] = 'Content-Transfer-Encoding: base64';
            $parts[] = '';
            $parts[] = chunk_split(base64_encode($this->textBody));
        }

        if ($hasHtml) {
            $parts[] = '--' . $altBoundary;
            $parts[] = 'Content-Type: text/html; charset=' . $this->charset;
            $parts[] = 'Content-Transfer-Encoding: base64';
            $parts[] = '';
            $parts[] = chunk_split(base64_encode($this->htmlBody));
        }

        return implode($eol, $parts);
    }

    private function quit(): void
    {
        $this->sendCommand('QUIT');
    }

    private function disconnect(): void
    {
        if (is_resource($this->socket)) {
            fclose($this->socket);
            $this->socket = null;
        }
    }

    public function getLog(): array
    {
        return $this->log;
    }

    /**
     * Очищает состояние Mailer для повторного использования.
     * Сбрасывает отправителя для предотвращения утечек данных в long-running процессах.
     */
    public function clear(): self
    {
        $this->to = [];
        $this->cc = [];
        $this->bcc = [];
        $this->subject = '';
        $this->textBody = '';
        $this->htmlBody = '';
        $this->attachments = [];
        $this->headers = [];
        $this->from = '';
        $this->fromName = '';
        return $this;
    }

    /**
     * Защита от CRLF-инъекций в заголовках SMTP/MIME
     */
    private function sanitizeHeader(string $value): string
    {
        return str_replace(["\r", "\n"], '', $value);
    }

    /**
     * Строгая валидация формата email-адреса
     */
    private function validateEmail(string $email): void
    {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new InvalidArgumentException('Некорректный email-адрес: ' . $email);
        }
    }
}