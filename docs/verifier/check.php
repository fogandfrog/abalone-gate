<?php
require __DIR__.'/client.php';
$bin = getenv('BIN');
foreach (['valid', 'maximum'] as $name) {
    $token = file_get_contents($name);
    $a = verifyAssertion($token, null, $bin);
    $b = verifyAssertion($token, 'test.sock', $bin);
    if ($a !== $b) throw new Exception('mode mismatch');
}
$invalid = ['invalid', file_get_contents('expired'), file_get_contents('valid').'A'];
if (is_file('downgrade')) {
    $invalid[] = file_get_contents('downgrade');
    $invalid[] = file_get_contents('previous');
    $doc = json_decode(file_get_contents('valid'), true, flags: JSON_THROW_ON_ERROR);
    foreach ($doc['signatures'] as $signature) {
        $invalid[] = json_encode(['payload' => $doc['payload'], 'signatures' => [$signature]], JSON_THROW_ON_ERROR);
    }
}
foreach ($invalid as $bad) {
    foreach ([null, 'test.sock'] as $socket) {
        try { verifyAssertion($bad, $socket, $bin); }
        catch (RuntimeException $e) { continue; }
        throw new Exception('invalid token accepted');
    }
}
