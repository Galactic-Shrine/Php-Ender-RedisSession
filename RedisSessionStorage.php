<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\RedisSession;

use GalacticShrine\Translation\Contracts\ExceptionMessages;
use GalacticShrine\Ender\Bridge\RedisClient\RedisClientInterface;
use GalacticShrine\Ender\Session\Exception\SessionConflictException;
use GalacticShrine\Ender\Session\SessionRecord;
use GalacticShrine\Ender\Session\Storage\VersionedSessionStorageInterface;
use InvalidArgumentException;
use JsonException;
use LogicException;
use RuntimeException;

/**
 * Shared, multi-host session persistence with atomic Redis Lua compare-and-swap.
 * Revoked or expired records cannot be recreated by a stale revision.
 * Requires Redis 6.2+ (EXPIREAT) and a trusted configured Redis connection.
 */
final readonly class RedisSessionStorage implements VersionedSessionStorageInterface
{
    private const string SAVE_SCRIPT = <<<'LUA'
local current = redis.call('GET', KEYS[1])
local expected = tonumber(ARGV[1])
local revision = 1
if expected < 0 then
    if current then return 0 end
else
    if not current then return 0 end
    local ok, record = pcall(cjson.decode, current)
    if not ok or tonumber(record.revision) ~= expected then return 0 end
    revision = expected + 1
end
local input = cjson.decode(ARGV[2])
input.revision = revision
redis.call('SET', KEYS[1], cjson.encode(input))
redis.call('EXPIREAT', KEYS[1], tonumber(ARGV[3]))
return revision
LUA;

    public function __construct(
        private RedisClientInterface $Redis,
        private string $Prefix = 'ender:session:',
    ) {
        if ($Prefix === '' || strlen($Prefix) > 128 || preg_match('/[\s\x00-\x1F]/', $Prefix)) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Invalid Redis session prefix.'),
                'ender.session.storage_prefix_invalid',
            );
        }
    }

    public function Read(string $Id): ?SessionRecord
    {
        $Raw = $this->Redis->Command('GET', $this->Key($Id));
        if ($Raw === false || $Raw === null) { return null; }
        if (!is_string($Raw)) {
            throw ExceptionMessages::Attach(
                new RuntimeException('Unexpected Redis session response.'),
                'ender.session.storage_response_invalid',
            );
        }
        try { $Record = json_decode($Raw, true, 32, JSON_THROW_ON_ERROR); }
        catch (JsonException $Error) {
            throw ExceptionMessages::Attach(
                new RuntimeException('Corrupted Redis session JSON.', 0, $Error),
                'ender.session.stored_record_invalid',
            );
        }
        if (!is_array($Record) || !is_array($Record['values'] ?? null)
            || !is_int($Record['expires_at'] ?? null) || !is_int($Record['revision'] ?? null)
            || $Record['revision'] < 1) {
            throw ExceptionMessages::Attach(
                new RuntimeException('Corrupted Redis session record.'),
                'ender.session.stored_record_invalid',
            );
        }
        if ($Record['expires_at'] <= time()) { return null; }
        return new SessionRecord($Id, $Record['values'], $Record['expires_at'], $Record['revision']);
    }

    /**
     * Direct unconditional writes deliberately disabled: bypassing CAS could resurrect
     * a revoked login. SessionManager always calls WriteIfUnchanged().
     */
    public function Write(SessionRecord $Record): void
    {
        throw ExceptionMessages::Attach(
            new LogicException('Use WriteIfUnchanged() for Redis sessions.'),
            'ender.session.update_requires_revision',
        );
    }

    public function WriteIfUnchanged(SessionRecord $Record, ?int $ExpectedRevision): int
    {
        if ($ExpectedRevision !== null && $ExpectedRevision < 1) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Expected revision must be positive.'),
                'ender.session.expected_revision_invalid',
            );
        }
        if ($Record->ExpiresAt <= time()) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Session has already expired.'),
                'ender.session.expired',
            );
        }
        try {
            $Data = json_encode([
                'values' => $Record->Values,
                'expires_at' => $Record->ExpiresAt,
                'revision' => 0,
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE, 32);
        } catch (JsonException $Error) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Session values must be JSON serializable.', 0, $Error),
                'ender.session.data_invalid',
            );
        }
        $Revision = $this->Redis->Command('EVAL', self::SAVE_SCRIPT, '1', $this->Key($Record->Id),
            (string) ($ExpectedRevision ?? -1), $Data, (string) $Record->ExpiresAt);
        if (!is_int($Revision) && !(is_string($Revision) && ctype_digit($Revision))) {
            throw ExceptionMessages::Attach(
                new RuntimeException('Unexpected Redis CAS result.'),
                'ender.session.storage_response_invalid',
            );
        }
        if ((int) $Revision < 1) { throw new SessionConflictException(); }
        return (int) $Revision;
    }

    public function Delete(string $Id): void
    {
        $this->Redis->Command('DEL', $this->Key($Id));
    }

    private function Key(string $Id): string
    {
        if (!preg_match('/\A[A-Za-z0-9_-]{16,128}\z/D', $Id)) {
            throw ExceptionMessages::Attach(
                new InvalidArgumentException('Invalid session ID for Redis storage.'),
                'ender.session.identifier_invalid',
            );
        }
        return $this->Prefix . $Id;
    }
}
