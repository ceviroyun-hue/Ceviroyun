<?php
declare(strict_types=1);

namespace PSS;

final class Scanner
{
    public const VERSION = '1.4.0-beta.1';
    // Heuristics, not proof of exploitability. Do not include matched source in findings.
    private const RULES = [
        ['M001','high','shell','~\\b(?:eval|assert)\\s*\\(\\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\\s*\\(~i'],
        ['M002','high','shell','~\\b(?:system|exec|shell_exec|passthru|popen|proc_open)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['M003','high','shell','~\\beval\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['M004','medium','obfuscation','~\\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\\s*\\(~i'],
        ['S001','high','sql','~(?:->\\s*(?:query|exec)|\\bmysqli_query)\\s*\\([^;\\r\\n]{0,500}\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S002','medium','xss','~\\b(?:echo|print)\\s+\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S003','high','include','~\\b(?:require|include)(?:_once)?\\s*\\(?\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S004','high','deserialize','~\\bunserialize\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['S005','medium','upload','~\\bmove_uploaded_file\\s*\\([^;\\r\\n]{0,500}\\$_FILES\\b~i'],
        ['S006','high','file_access','~\\b(?:file_get_contents|file_put_contents|readfile|fopen|unlink|copy)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b~i'],
        ['K001','high','secret','~(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b|\\bgh[pousr]_[A-Za-z0-9]{30,}\\b)~'],
        ['K002','medium','secret','~\\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|db[_-]?password|password)\\b[\\x22\\x27]?\\s*(?:=>|=|:)\\s*[\\x22\\x27][^\\x22\\x27\\r\\n$]{8,}[\\x22\\x27]~i'],
    ];
    // Unquoted dotenv assignments only, to avoid flagging arbitrary text.
    private const ENV_RULE = '~^[ \\t]*(?:export[ \\t]+)?(?:[A-Z0-9]+_)*(?:PASSWORD|PASSWD|API_KEY|SECRET|SECRET_KEY|ACCESS_TOKEN|TOKEN|CLIENT_SECRET|PRIVATE_KEY)[ \\t]*=[ \\t]*[^\\s#\\x22\\x27$]{8,}[ \\t]*(?:#[^\\r\\n]*)?\\r?$~mi';
    private const PHP_EXT = ['php','php3','php4','php5','php7','php8','phtml','phar','inc'];
    private const TEXT_EXT = ['env','ini','conf','config','json','yaml','yml','js','ts','html','htm','txt','xml','sql','pem','key','log'];

    // Header checks are lightweight indicators only; never decode or execute an image.
    private static function imageHeader(string $ext,string $data): bool
    {
        return match($ext) {
            'jpg','jpeg'=>str_starts_with($data,"\xFF\xD8\xFF"),
            'png'=>str_starts_with($data,"\x89PNG\r\n\x1A\n"),
            'gif'=>str_starts_with($data,'GIF87a') || str_starts_with($data,'GIF89a'),
            'webp'=>strlen($data)>=12 && substr($data,0,4)==='RIFF' && substr($data,8,4)==='WEBP',
            'ico'=>str_starts_with($data,"\x00\x00\x01\x00"),
            default=>true,
        };
    }

    public static function inside(string $path, string $root): bool
    {
        $root = rtrim($root, DIRECTORY_SEPARATOR);
        return $path === $root || str_starts_with($path, $root . DIRECTORY_SEPARATOR);
    }

    public static function run(array $config, ?array $baseline = null): array
    {
        $root = realpath($config['scan_root']);
        if ($root === false || !is_dir($root) || $root === DIRECTORY_SEPARATOR) {
            throw new \RuntimeException('Invalid scan root.');
        }
        $exclude = array_values(array_filter(array_map('realpath', $config['exclude'] ?? [])));
        $exclude=array_values(array_unique($exclude));
        sort($exclude);
        $maxFiles = max(1, min(50000, (int)($config['max_files'] ?? 5000)));
        $maxBytes = max(1024, min(8388608, (int)($config['max_bytes'] ?? 2097152)));
        $seconds = max(1, min(300, (int)($config['seconds'] ?? 12)));
        $scope = hash('sha256', json_encode([$root,$exclude,$maxBytes], JSON_THROW_ON_ERROR));
        $start = microtime(true);
        $count = $skipped = $errors = $total = 0;
        $hashes = [];
        $buckets=['high'=>[],'medium'=>[],'info'=>[]];
        $stored = 0;
        $severityCounts=['high'=>0,'medium'=>0,'info'=>0];
        $stopped = false;
        $limited = false;
        $add = static function (string $id,string $severity,string $category,string $file,int $line=0) use (&$buckets,&$stored,&$total,&$limited,&$severityCounts): void {
            ++$total; ++$severityCounts[$severity];
            // Preserve the highest severity evidence when the bounded report fills.
            if ($stored >= 2000) {
                $limited = true;
                if ($severity === 'info') return;
                if ($buckets['info'] !== []) array_pop($buckets['info']);
                elseif ($severity === 'high' && $buckets['medium'] !== []) array_pop($buckets['medium']);
                else return;
                --$stored;
            }
            $buckets[$severity][] = compact('id','severity','category','file','line');
            ++$stored;
        };
        $stack = [$root];
        while ($stack) {
            if (microtime(true)-$start >= $seconds || $count >= $maxFiles) { $stopped=true; break; }
            $path = array_pop($stack);
            if (is_link($path)) { ++$skipped; continue; }
            $resolved=realpath($path);
            if ($resolved === false || !self::inside($resolved,$root)) { ++$errors; continue; }
            foreach ($exclude as $ex) {
                if (self::inside($resolved,$ex)) { ++$skipped; continue 2; }
            }
            if (in_array(basename($path),['.git','node_modules','vendor'],true) && is_dir($path)) { ++$skipped; continue; }
            if (is_dir($path)) {
                try {
                    // Limit queued paths as well as files to keep memory bounded.
                    foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
                        if (count($stack) >= $maxFiles*2 || microtime(true)-$start >= $seconds) { $stopped=true; break 2; }
                        $stack[]=$entry->getPathname();
                    }
                } catch (\UnexpectedValueException) { ++$errors; }
                continue;
            }
            if (!is_file($path)) { ++$skipped; continue; }
            ++$count;
            $relative=substr($resolved,strlen($root)+1);
            if (preg_match('//u',$relative)!==1) { ++$errors; continue; }
            // Names may themselves contain sensitive data; reports remain private.
            $mode=@fileperms($path);
            if ($mode!==false && ($mode & 0002)) $add('P001','medium','permissions',$relative);
            $size=@filesize($path);
            if ($size===false || !is_readable($path)) { ++$errors; continue; }
            if ($size>$maxBytes) { ++$skipped; continue; }
            $handle=@fopen($path,'rb');
            if (!$handle) { ++$errors; continue; }
            $info=fstat($handle);
            $actual=@lstat($path);
            if (!$info || !$actual || $info['ino']!==$actual['ino'] || $info['dev']!==$actual['dev'] || ($actual['mode'] & 0170000)!==0100000 || is_link($path) || realpath($path)!==$resolved) {
                fclose($handle); ++$errors; continue;
            }
            $data=stream_get_contents($handle,$maxBytes+1);
            fclose($handle);
            if ($data===false) { ++$errors; continue; }
            if (strlen($data)>$maxBytes) { ++$skipped; continue; }
            $hashes[$relative]=hash('sha256',$data);
            $ext=strtolower(pathinfo($path,PATHINFO_EXTENSION));
            $tag=preg_match('~<\?php(?=\s|$)|<\?=~i',$data,$tagMatch,PREG_OFFSET_CAPTURE)===1;
            $php=in_array($ext,self::PHP_EXT,true) || $tag;
            $basename=strtolower(basename($path));
            foreach (ConfigReview::inspect($basename,$data) as $f) $add($f['id'],$f['severity'],$f['category'],$relative,$f['line']);
            $image=in_array($ext,['jpg','jpeg','png','gif','webp','ico'],true);
            $log=$ext==='log' || preg_match('~(?:^|[._-])log(?:[._-]|$)|^(?:error_log|access_log)(?:[._-]|$)~i',$basename)===1;
            if ($tag && $log) $add('M009','medium','log_php',$relative,substr_count(substr($data,0,$tagMatch[0][1]),"\n")+1);
            if ($image && !self::imageHeader($ext,$data)) $add('M010','medium','image_header',$relative);
            if ($tag && !$image && !$log && !in_array($ext,self::PHP_EXT,true)) $add('M011','medium','unexpected_php',$relative,substr_count(substr($data,0,$tagMatch[0][1]),"\n")+1);
            if (($image || $log) && preg_match('~\.(?:php[0-9]*|phtml|phar)\.~i',$basename)) $add('M012','medium','double_extension',$relative);
            // Names are weak indicators, not malware family attribution.
            if ($php && preg_match('~(?:^|[._-])(?:c99(?:shell)?|webr00t(?:shell)?|bypass[-_]?shell)(?:[._-]|$)~i',basename($path))) {
                $add('M006','medium','shell_name',$relative);
            }
            if ($php && preg_match('~\b(?:c99shell|webr00t(?:shell)?|bypass[-_ ]shell)\b~i',$data,$marker,PREG_OFFSET_CAPTURE)) {
                $add('M007','medium','shell_marker',$relative,substr_count(substr($data,0,$marker[0][1]),"\n")+1);
            }
            // Co-occurring concealment and execution indicators warrant manual review.
            if ($php && preg_match('~\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(~i',$data)
                && preg_match('~\b(?:eval|assert|system|exec|shell_exec|passthru|proc_open|popen)\s*\(~i',$data)
                && preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i',$data)) {
                $add('M008','high','shell_combined',$relative);
            }
            if ($tag && $image) $add('M005','high','disguised',$relative);
            if (!$php && !$log && !in_array($ext,self::TEXT_EXT,true) && !in_array(strtolower(basename($path)),['.env','.htaccess'],true) && !str_starts_with(strtolower(basename($path)),'.env.')) continue;
            if ($basename==='.env' || str_starts_with($basename,'.env.')) {
                $result=preg_match(self::ENV_RULE,$data,$match,PREG_OFFSET_CAPTURE);
                if ($result===false) ++$errors;
                elseif ($result===1) $add('K003','medium','secret',$relative,substr_count(substr($data,0,$match[0][1]),"\n")+1);
            }
            foreach (self::RULES as [$id,$severity,$category,$regex]) {
                if (!$php && $id[0]!=='K') continue;
                $result=preg_match($regex,$data,$match,PREG_OFFSET_CAPTURE);
                if ($result===false) { ++$errors; continue; }
                if ($result===1) {
                    $line=substr_count(substr($data,0,$match[0][1]),"\n")+1;
                    $add($id,$severity,$category,$relative,$line);
                }
            }
        }
        ksort($hashes);
        // Excluded, oversized, symlink and nonregular files never participate.
        $complete=!$stopped && $errors===0;
        $changes=['new'=>0,'modified'=>0,'removed'=>0,'status'=>'none'];
        if ($baseline!==null) {
            if (($baseline['scope']??'')!==$scope || !is_array($baseline['hashes']??null)) {
                $changes['status']='incompatible';
            } else {
                $changes['status']=$complete?'compared':'partial';
                foreach ($hashes as $name=>$hash) {
                    if (!isset($baseline['hashes'][$name])) { ++$changes['new']; $add('I001','info','integrity_new',(string)$name); }
                    elseif (!hash_equals($baseline['hashes'][$name],$hash)) { ++$changes['modified']; $add('I002','medium','integrity_changed',(string)$name); }
                }
                // An unreadable, oversized or symlink-replaced file is not a confirmed deletion.
                if ($complete) foreach ($baseline['hashes'] as $name=>$hash) {
                    if (!isset($hashes[$name]) && !file_exists($root.DIRECTORY_SEPARATOR.$name) && !is_link($root.DIRECTORY_SEPARATOR.$name)) {
                        ++$changes['removed']; $add('I003','medium','integrity_removed',(string)$name);
                    }
                }
            }
        }
        $findings=array_merge($buckets['high'],$buckets['medium'],$buckets['info']);
        $order=['high'=>0,'medium'=>1,'info'=>2];
        usort($findings,static fn(array $a,array $b):int=>($order[$a['severity']]<=>$order[$b['severity']]) ?: strcmp($a['file'],$b['file']));
        return ['version'=>self::VERSION,'date'=>gmdate('c'),'scope'=>$scope,'complete'=>$complete,'limited'=>$limited,'scanned'=>$count,'hashed'=>count($hashes),'skipped'=>$skipped,'errors'=>$errors,'seconds'=>round(microtime(true)-$start,2),'total'=>$total,'severity_counts'=>$severityCounts,'findings'=>$findings,'changes'=>$changes,'hashes'=>$hashes];
    }
}
