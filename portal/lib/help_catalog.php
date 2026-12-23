<?php
/** Validate the two release indexes independently before returning their articles. */
declare(strict_types=1);

final class HelpCatalogException extends RuntimeException {
    public function __construct(public readonly string $reason = 'help_catalog_invalid') {
        parent::__construct($reason);
    }
}

final class HelpCatalog {
    private const ARTICLE_KEYS = [
        'id', 'app', 'audience', 'title', 'summary', 'keywords', 'ui_labels', 'related', 'anchor',
        'audience_label', 'application', 'order', 'legacy_guide', 'last_verified', 'body', 'approval',
    ];
    private const APPS = ['id', 'safeharbor', 'milepost', 'coastmark', 'companion', 'all'];
    private const AUDIENCES = [
        'customer' => ['owner_admin', 'employee', 'viewer'],
        'staff' => ['technician', 'msp_admin', 'bookkeeper'],
    ];
    private const RESERVED_ANCHORS = [
        'safeharbor' => ['contact', 'guide-q'],
        'id' => ['help-q', 'help-results'],
        'staff' => ['help-q', 'help-results'],
    ];
    private const APPROVERS = ['gpt-6.2-astra', 'fable-5.2', 'sol-6.2', 'opus-5.5', 'opus-5.6'];
    private static array $cached = [];
    private static ?string $root = null;

    public static function index(string $index): array {
        self::expect(isset(self::AUDIENCES[$index]));
        return self::$cached[$index] ??= self::load($index, self::$root ?? __DIR__.'/../resources/help');
    }

    /** Select a catalog root for hermetic tests and the release sync. */
    public static function useDir(?string $dir): void {
        self::expect(PHP_SAPI === 'cli');
        self::$root = $dir;
        self::$cached = [];
    }

    private static function expect(bool $valid): void {
        if (!$valid) {
            throw new HelpCatalogException();
        }
    }

    private static function keys(mixed $object, array $expected): void {
        self::expect($object instanceof stdClass && count((array)$object) === count($expected)
            && array_diff_key(array_flip($expected), (array)$object) === []);
    }

    private static function readBytes(string $path): string {
        self::expect(!@is_link($path) && @is_file($path) && @is_readable($path));
        $bytes = @file_get_contents($path);
        self::expect($bytes !== false && !str_contains($bytes, "\r"));
        return $bytes;
    }

    private static function load(string $name, string $root): array {
        $root = str_replace('\\', '/', $root);
        self::expect($root !== '' && !str_contains($root, "\0") && !str_contains($root, '://') && !str_starts_with($root, '//'));
        $dir = $root.'/'.$name;
        self::expect(!@is_link($root) && !@is_link($dir));
        $filename = $name.'-index.json';
        $manifestBytes = self::readBytes($dir.'/help-manifest.json');
        $indexBytes = self::readBytes($dir.'/'.$filename);
        try {
            $manifest = json_decode($manifestBytes, false, 32, JSON_THROW_ON_ERROR);
            self::keys($manifest, ['format', 'index', 'version', 'files', 'hash_format']);
            self::keys($manifest->files, [$filename]);
            $file = $manifest->files->$filename;
            self::keys($file, ['sha256', 'bytes']);
            self::expect($file->sha256 === hash('sha256', $indexBytes) && $file->bytes === strlen($indexBytes));
            self::expect($manifest->format === '8west-help-manifest-v1' && $manifest->index === $name
                && $manifest->hash_format === 'SHA-256 of the exact LF file bytes'
                && is_string($manifest->version) && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $manifest->version) === 1);

            // Keep JSON objects distinct from lists during validation, including {} versus [].
            $index = json_decode($indexBytes, false, 32, JSON_THROW_ON_ERROR);
            self::keys($index, ['format', 'index', 'version', 'articles']);
            self::expect($index->format === '8west-help-index-v1' && $index->index === $name
                && $index->version === $manifest->version && is_array($index->articles));
            $ids = $anchors = [];
            foreach ($index->articles as $article) {
                self::validateArticle($article, $name);
                $pageGroup = $article->app === 'companion' ? 'safeharbor' : $article->app;
                if ($name === 'staff') {
                    $pageGroup = 'staff';
                    self::expect(!in_array($article->id, self::RESERVED_ANCHORS['staff'], true));
                }
                $legacy = (int)$article->legacy_guide;
                self::expect(!in_array($article->anchor, self::RESERVED_ANCHORS[$pageGroup] ?? [], true));
                self::expect(!isset($ids[$article->id]) && !isset($anchors[$pageGroup][$legacy][$article->anchor]));
                $ids[$article->id] = true;
                $anchors[$pageGroup][$legacy][$article->anchor] = true;
            }
            $rows = json_decode($indexBytes, true, 32, JSON_THROW_ON_ERROR);
            foreach ($rows['articles'] as $article) {
                self::expect(strlen(help_catalog_body_text($article['body'])) <= 6000);
                foreach ($article['related'] as $id) {
                    self::expect($id !== $article['id'] && isset($ids[$id]));
                }
            }
            return $rows;
        } catch (JsonException) {
            throw new HelpCatalogException();
        }
    }

    private static function stringList(mixed $list): void {
        self::expect(is_array($list));
        foreach ($list as $value) {
            self::expect(is_string($value));
        }
    }

    private static function validateArticle(mixed $article, string $name): void {
        self::keys($article, self::ARTICLE_KEYS);
        foreach (['id', 'app', 'title', 'summary', 'anchor'] as $field) {
            self::expect(is_string($article->$field));
        }
        foreach (['audience', 'keywords', 'ui_labels', 'related'] as $field) {
            self::stringList($article->$field);
        }
        self::expect(($article->audience_label === null || is_string($article->audience_label))
            && ($article->application === null || is_string($article->application))
            && is_int($article->order) && $article->order >= 0 && is_bool($article->legacy_guide));
        self::keys($article->approval, ['approved_by', 'verdict']);
        self::expect(in_array($article->approval->approved_by, self::APPROVERS, true)
            && is_string($article->approval->verdict) && trim($article->approval->verdict) !== '');
        self::keys($article->last_verified, ['date', 'commit']);
        $verified = $article->last_verified;
        self::expect(is_string($verified->date) && preg_match('/\A(\d{4})-(\d{2})-(\d{2})\z/', $verified->date, $date) === 1
            && checkdate((int)$date[2], (int)$date[3], (int)$date[1])
            && is_string($verified->commit) && preg_match('/\A[0-9a-f]{7,40}\z/', $verified->commit) === 1);
        self::expect(in_array($article->app, self::APPS, true) && strlen($article->id) <= 64
            && preg_match('/\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\z/', $article->id) === 1
            && preg_match('/\A[a-z][a-z0-9-]{0,63}\z/', $article->anchor) === 1);
        $audiences = self::AUDIENCES[$name];
        self::expect($article->audience !== [] && array_diff($article->audience, $audiences) === []
            && count(array_unique($article->audience)) === count($article->audience));
        if ($article->legacy_guide) {
            self::expect($name === 'customer' && $article->app === 'safeharbor' && count($article->audience) === count($audiences));
        }
        self::expect(preg_match('/\A[^\r\n]{1,200}\z/u', $article->summary) === 1
            && !str_contains($article->summary, '**') && !str_contains($article->summary, '`'));
        self::validateBody($article->body);
    }

    private static function validateBody(mixed $body): void {
        if (($body->format ?? null) === 'text') {
            self::keys($body, ['format', 'text']);
            self::expect(is_string($body->text));
            return;
        }
        self::keys($body, ['format', 'blocks']);
        self::expect($body->format === 'blocks' && is_array($body->blocks) && $body->blocks !== []);
        foreach ($body->blocks as $block) {
            if (($block->type ?? null) === 'paragraph') {
                self::keys($block, ['type', 'text']);
                self::expect(is_string($block->text));
            } else {
                self::keys($block, ['type', 'items']);
                self::expect($block->type === 'steps');
                self::stringList($block->items);
                self::expect($block->items !== []);
            }
        }
    }
}

function help_catalog_index(string $index): array {
    return HelpCatalog::index($index);
}

function help_catalog_use_dir(?string $dir): void {
    HelpCatalog::useDir($dir);
}

function help_catalog_search_query(string $raw): string {
    return mb_check_encoding($raw, 'UTF-8') ? mb_substr(trim($raw), 0, 100, 'UTF-8') : '';
}

/** Distinct lowercase words of two or more characters. The query keeps its first eight; fields keep all. */
function help_catalog_search_tokens(string $text, ?int $max = null): array {
    $words = preg_split('/[^\p{L}\p{N}]+/u', mb_strtolower($text, 'UTF-8'), -1, PREG_SPLIT_NO_EMPTY);
    $tokens = [];
    foreach ($words ?: [] as $word) {
        if (mb_strlen($word, 'UTF-8') < 2 || in_array($word, $tokens, true)) continue;
        $tokens[] = $word;
        if ($max !== null && count($tokens) === $max) break;
    }
    return $tokens;
}

/** Preserve paragraph breaks and step numbers in the approved plain text. */
function help_catalog_body_text(array $body): string {
    if ($body['format'] === 'text') return $body['text'];
    $paragraphs = [];
    foreach ($body['blocks'] as $block) {
        if ($block['type'] === 'paragraph') {
            $paragraphs[] = $block['text'];
            continue;
        }
        $steps = [];
        foreach ($block['items'] as $i => $item) {
            $steps[] = ($i + 1).'. '.$item;
        }
        $paragraphs[] = implode("\n", $steps);
    }
    return implode("\n\n", $paragraphs);
}

/** Rank only the supplied rows. Equal scores retain their input order. */
function help_catalog_search(array $rows, string $query, int $limit): array {
    if ($limit < 1) return [];
    $tokens = help_catalog_search_tokens(help_catalog_search_query($query), 8);
    if ($tokens === []) return [];

    $matches = [];
    foreach ($rows as $row) {
        $score = 0;
        $titleOrKeywordHit = false;
        foreach (['title'=>5, 'keywords'=>4, 'summary'=>3, 'body'=>1] as $field => $weight) {
            $text = match ($field) {
                'keywords' => implode(' ', $row['keywords']),
                'body' => is_array($row['body']) ? help_catalog_body_text($row['body']) : $row['body'],
                default => $row[$field],
            };
            $words = help_catalog_search_tokens($text);
            foreach ($tokens as $token) {
                foreach ($words as $word) {
                    if (str_starts_with($word, $token)) {
                        $score += $weight;
                        if ($field === 'title' || $field === 'keywords') $titleOrKeywordHit = true;
                        break;
                    }
                }
            }
        }
        if ($score > 0) {
            $row['score'] = $score;
            $row['title_or_keyword_hit'] = $titleOrKeywordHit;
            $matches[] = $row;
        }
    }
    usort($matches, static fn(array $a, array $b): int => $b['score'] <=> $a['score']);
    return array_slice($matches, 0, $limit);
}
