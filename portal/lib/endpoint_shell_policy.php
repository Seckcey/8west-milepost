<?php
/** Composable local diagnostics, not task recipes. No model safety label is accepted. */
declare(strict_types=1);
const ENDPOINT_SHELL_POLICY = 1;
const ENDPOINT_SHELL_LIMIT = 16384;

function endpoint_shell_catalog(): array
{
    static $catalog;
    return $catalog ??= json_decode(file_get_contents(__DIR__.'/../resources/endpoint-shell-policy.json'),true,16,JSON_THROW_ON_ERROR);
}
function endpoint_shell_keys(array $value,array $expected): bool
{ $keys=array_keys($value);sort($keys);sort($expected);return $keys===$expected; }
function endpoint_shell_literal(string $value): string
{ return "'".str_replace("'","''",$value)."'"; }

/** A refused plan. The message is the rule's code; the rest says where, in names that only come from the catalog. */
final class EndpointShellRefused extends InvalidArgumentException
{
    public function __construct(string $code,public readonly int $command=0,public readonly string $place='',public readonly string $needs='')
    { parent::__construct($code); }
}

/** The rule a plan broke, for the case record and the planner's next turn. It never repeats text from the plan. */
function endpoint_shell_rule(Throwable $e): string
{
    if($e instanceof JsonException)return 'it starts with [ but is not valid JSON; ordinary PowerShell must not start with [';
    if(!$e instanceof EndpointShellRefused)return 'it could not be read';
    $rule=match($e->getMessage()){
        'invalid_pipeline'=>'send one to six commands, each with only command and parameters, and at most 12 parameters',
        'unsupported_command'=>$e->place===''?'it is not in the catalog':'only the first command can be a source, and it must be one',
        'invalid_parameter'=>'each parameter has only name and values, appears once, and takes one value unless the catalog allows a list',
        'unsupported_parameter'=>$e->needs===''?'a parameter is not in the catalog for this command':'it takes '.$e->needs,
        'invalid_value'=>'each value must be at most 200 plain printable ASCII characters',
        'unsupported_value'=>'the value must be '.match($e->needs){
            'property','properties'=>'a plain property name, no expressions',
            'ids'=>'a number','count'=>'a whole number from 1 to 100','drive'=>'one letter',
            'event_xpath'=>'an XPath that starts with * or Event, without XML tags',
            'names','literal'=>'filled in',default=>'listed in the catalog'},
        'missing_parameter'=>'it needs '.$e->needs,
        'invalid_comparison'=>'it needs exactly one comparison switch',
        default=>'it is not allowed',
    };
    return $e->command===0?$rule:'command '.$e->command.($e->place===''?'':' ('.$e->place.')').': '.$rule;
}

/** Validate types, parameter sets, command position and local-only arguments before compilation. */
function endpoint_shell_plan(mixed $plan): array
{
    $catalog=endpoint_shell_catalog();
    if(!is_array($plan)||!array_is_list($plan)||count($plan)<1||count($plan)>6)throw new EndpointShellRefused('invalid_pipeline');
    foreach($plan as $index=>$stage){
        if(!is_array($stage)||!endpoint_shell_keys($stage,['command','parameters'])||!is_string($stage['command'])
            ||!is_array($stage['parameters'])||!array_is_list($stage['parameters'])||count($stage['parameters'])>12)
            throw new EndpointShellRefused('invalid_pipeline',$index+1);
        $definition=$catalog['commands'][$stage['command']]??null;
        $at=$definition?$stage['command']:'';
        if(!$definition||$definition['source']!==($index===0))throw new EndpointShellRefused('unsupported_command',$index+1,$at);
        $seen=[];
        foreach($stage['parameters'] as $parameter){
            if(!is_array($parameter)||!endpoint_shell_keys($parameter,['name','values'])||!is_string($parameter['name'])
                ||isset($seen[$parameter['name']])||!is_array($parameter['values'])||!array_is_list($parameter['values']))
                throw new EndpointShellRefused('invalid_parameter',$index+1,$at);
            $name=$parameter['name'];$type=$definition['parameters'][$name]??null;$values=$parameter['values'];$seen[$name]=true;
            if(!$type)throw new EndpointShellRefused('unsupported_parameter',$index+1,$at);
            $where=$at.' -'.$name;
            if($type==='switch'?count($values)!==0:count($values)<1||count($values)>20)
                throw new EndpointShellRefused('unsupported_parameter',$index+1,$where,$type==='switch'?'no values':'1 to 20 values');
            if(!in_array($type,['names','ids','properties','switch'],true)&&count($values)!==1)throw new EndpointShellRefused('invalid_parameter',$index+1,$where);
            foreach($values as $value){
                // Built-in checks accept plain values only.
                if(!is_string($value)||strlen($value)>200||preg_match('/\A[\x20-\x7E]*\z/',$value)!==1)throw new EndpointShellRefused('invalid_value',$index+1,$where);
                $valid=match($type){
                    'names','literal'=>trim($value)!=='',
                    'property','properties'=>preg_match('/\A[A-Za-z][A-Za-z0-9_]{0,63}\z/D',$value)===1,
                    'ids'=>preg_match('/\A[0-9]{1,9}\z/D',$value)===1,
                    'count'=>preg_match('/\A[0-9]{1,3}\z/D',$value)===1&&(int)$value>=1&&(int)$value<=100,
                    'drive'=>preg_match('/\A[A-Za-z]\z/D',$value)===1,
                    'cim_class'=>in_array($value,$catalog['cim_classes'],true),
                    'event_log'=>in_array($value,$catalog['event_logs'],true),
                    'event_xpath'=>(str_starts_with($value,'*')||str_starts_with($value,'Event'))&&preg_match('~<[A-Za-z_:!?/]~',$value)===0,
                    'tcp_state'=>in_array($value,$catalog['tcp_states'],true),
                    default=>false,
                };
                if(!$valid)throw new EndpointShellRefused('unsupported_value',$index+1,$where,$type);
            }
        }
        if(array_diff($definition['required']??[],array_keys($seen)))throw new EndpointShellRefused('missing_parameter',$index+1,$at,implode(', ',$definition['required']));
        if($stage['command']==='Where-Object'&&count(array_intersect(array_keys($seen),['EQ','NE','GT','GE','LT','LE','Like','NotLike']))!==1)
            throw new EndpointShellRefused('invalid_comparison',$index+1,$at);
    }
    return $plan;
}

function endpoint_shell_compile(array $plan): string
{
    $catalog=endpoint_shell_catalog();$commands=[];
    foreach(endpoint_shell_plan($plan) as $stage){
        $command=$catalog['commands'][$stage['command']]['module'].'\\'.$stage['command'];
        foreach($stage['parameters'] as $p){
            $command.=' -'.$p['name'];
            if($p['values']!==[])$command.=' '.implode(',',array_map('endpoint_shell_literal',$p['values']));
        }
        $commands[]=$command;
    }
    return '$ErrorActionPreference = \'Stop\'; $ProgressPreference = \'SilentlyContinue\'; '.implode(' | ',$commands)
        .' | Microsoft.PowerShell.Utility\\Select-Object -First 100 | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress';
}

/** Only our exact compiler output is automatic on the background service. */
function endpoint_shell_script_plan(string $script): ?array
{
    $prefix='$ErrorActionPreference = \'Stop\'; $ProgressPreference = \'SilentlyContinue\'; ';
    $suffix=' | Microsoft.PowerShell.Utility\\Select-Object -First 100 | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress';
    if(!str_starts_with($script,$prefix)||!str_ends_with($script,$suffix)||strlen($script)>8192||preg_match('/[^\x20-\x7E]/',$script))return null;
    // A tokenizer consumes every byte. Quoted pipe/comma/semicolon characters remain literal data.
    $body=substr($script,strlen($prefix),-strlen($suffix));$tokens=[];$offset=0;
    while($offset<strlen($body)){
        if(!preg_match('/\G(?: +|\x27((?:[^\x27]|\x27\x27)*)\x27|([A-Za-z][A-Za-z0-9.]*\\\\[A-Za-z-]+)|(-[A-Za-z]+)|([,|]))/A',$body,$m,0,$offset))return null;
        $offset+=strlen($m[0]);
        if(trim($m[0])==='')continue;
        $tokens[]=[$m[0][0]==="'"?'value':(str_starts_with($m[0],'-')?'parameter':($m[0]===','||$m[0]==='|'?$m[0]:'command')),
            $m[0][0]==="'"?str_replace("''","'",$m[1]):$m[0]];
    }
    $plan=[];$i=0;
    while($i<count($tokens)){
        if($tokens[$i][0]!=='command')return null;
        $parts=explode('\\',$tokens[$i++][1]);$stage=['command'=>$parts[1],'parameters'=>[]];
        if((endpoint_shell_catalog()['commands'][$stage['command']]['module']??null)!==$parts[0])return null;
        while($i<count($tokens)&&$tokens[$i][0]!=='|'){
            if($tokens[$i][0]!=='parameter')return null;
            $parameter=['name'=>substr($tokens[$i++][1],1),'values'=>[]];
            if($i<count($tokens)&&$tokens[$i][0]==='value'){
                $parameter['values'][]=$tokens[$i++][1];
                while($i<count($tokens)&&$tokens[$i][0]===','){
                    $i++;if(($tokens[$i][0]??null)!=='value')return null;$parameter['values'][]=$tokens[$i++][1];
                }
            }
            $stage['parameters'][]=$parameter;
        }
        $plan[]=$stage;
        if($i<count($tokens)){ $i++;if($i===count($tokens))return null; }
    }
    try{return hash_equals(endpoint_shell_compile($plan),$script)?$plan:null;}catch(InvalidArgumentException){return null;}
}

/** What is kept and shown of an event query that found nothing, in place of its error. */
const ENDPOINT_SHELL_NOTHING = "[the check ran and found nothing]\nNo events were found that match the specified selection criteria.";

/**
 * Windows ends an event query that matches nothing with an error and exit code 1. For our own compiled query, and that one sentence
 * alone, it is an answer: there are no such events. $result is the output, or what was stored of it. A caller may only have the first
 * part of a long output, so a long one is never it.
 */
function endpoint_shell_found_nothing(?string $script,?string $status,mixed $exit,?string $result): bool
{
    return $status==='error'&&(string)$exit==='1'&&strlen((string)$result)<=200
        &&preg_match('/\A(?:\[(?:job status: error, exit code: 1|the check ran and found nothing)\])?\s*No events were found that match the specified selection criteria\.\s*\z/',(string)$result)===1
        &&(endpoint_shell_script_plan((string)$script)[0]['command']??null)==='Get-WinEvent';
}

function endpoint_shell_scrub(string $text): string
{
    $text=mb_convert_encoding($text,'UTF-8','UTF-8');
    $text=preg_replace('/-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)/s','[redacted private key]',$text);
    $text=preg_replace('/\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/','[redacted credential]',$text);
    $text=preg_replace('/\b(password|passwd|api[_ -]?key|access[_ -]?token|authorization|client[_ -]?secret)\s*[:=]\s*[^\r\n]+/i','$1=[redacted]',$text);
    return mb_strcut($text,0,ENDPOINT_SHELL_LIMIT,'UTF-8');
}
