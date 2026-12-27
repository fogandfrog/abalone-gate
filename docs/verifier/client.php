<?php
declare(strict_types=1);

// All errors must deny access. Never pass request data as a socket or binary path.
function verifyAssertion(#[SensitiveParameter] string $token, ?string $socket = null,
                         string $binary = '/usr/local/bin/abalone-verifier'): array {
    if (!$token || strlen($token) > 16384 || strpbrk($token, "\r\n ") !== false
        || (str_contains($token, ',') && !str_starts_with($token, '{'))) {
        throw new InvalidArgumentException('Invalid assertion');
    }
    if ($socket !== null) {
        $curl = curl_init('http://localhost/v1/verify');
        curl_setopt_array($curl, [
            CURLOPT_UNIX_SOCKET_PATH => $socket, CURLOPT_PROXY => '',
            CURLOPT_POSTFIELDS => $token, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => 7000, CURLOPT_FOLLOWLOCATION => false,
        ]);
        $raw = curl_exec($curl);
        if (!is_string($raw) || curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) {
            throw new RuntimeException('Verification failed');
        }
    } else {
        $proc = proc_open([$binary, 'verify'], [
            ['pipe', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']
        ], $pipes);
        if (!is_resource($proc)) throw new RuntimeException('Unavailable');
        $end = hrtime(true) + 7000000000;
        try {
            foreach ($pipes as $stream) stream_set_blocking($stream, false);
            $raw = '';
            while (true) {
                if (hrtime(true) >= $end) throw new RuntimeException('Timeout');
                $read = [$pipes[1]];
                $write = isset($pipes[0]) ? [$pipes[0]] : [];
                $except = [];
                if (stream_select($read, $write, $except, 0, 50000) === false) {
                    throw new RuntimeException('Pipe failure');
                }
                if ($write) {
                    $n = fwrite($pipes[0], $token);
                    if (!$n) throw new RuntimeException('Write failed');
                    $token = substr($token, $n);
                    if ($token === '') { fclose($pipes[0]); unset($pipes[0]); }
                }
                if ($read) {
                    $data = fread($pipes[1], 16384);
                    if ($data === false || strlen($raw .= $data) > 524288) {
                        throw new RuntimeException('Invalid response');
                    }
                    if (feof($pipes[1]) && !proc_get_status($proc)['running']) break;
                }
            }
        } finally {
            foreach ($pipes as $stream) fclose($stream);
            if (proc_get_status($proc)['running']) proc_terminate($proc, 9);
            $exit = proc_close($proc);
        }
        if ($exit !== 0) throw new RuntimeException('Verification failed');
    }
    $value = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    if (($value['ver'] ?? null) !== 1 || empty($value['sub']) || empty($value['sid'])) {
        throw new RuntimeException('Invalid response');
    }
    return $value;
}
