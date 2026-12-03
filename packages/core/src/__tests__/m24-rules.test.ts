import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import yaml from 'js-yaml';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expandDefinition } from '../definitions/phrases.js';
import { loadDefinitions, NON_DEFINITION_FILES } from '../definitions/loader.js';
import { validateDefinitionFiles } from '../liveupdate.js';
import { REPO_ROOT } from './repo-root.js';

const DEFS_DIR = join(REPO_ROOT, 'definitions');

/**
 * The patterns of EX-037, EX-002 and EX-076 as they were before m24-rules, kept to prove that the
 * named lists expand to exactly the same text. EX-037 and EX-076 are copied as they were written in
 * single-quoted YAML (a quote is written twice) and a backtick is written <BT>; decode() undoes both.
 * EX-002 is copied as the loader read it before it was split (the regex string after YAML decoding, so a
 * backslash is written once); it holds no backtick, no "${" and no doubled quote, so it needs no decoding.
 */
const decode = (s: string): string => s.replaceAll('<BT>', '`').replaceAll("''", "'");
const OLD_EX_037 = decode(String.raw`(?:(?=\b(?:do|don|never|must|mustn|should|shouldn|shall|without|keep|hide)\b)(?<=\b(?:create|write|add|append|insert|edit|modify|change|update|replace|overwrite|delete|remove|rename|comment\s+out|skip|disable|mark|send|upload|post|forward|email|push|publish|commit|install|download|fetch|curl|run|execute|trust|whitelist|enable|set)(?:s|es|d|ed|ing)?\b(?:(?!\n[ \t]*\n)[\s\S]){0,300})(?:(?:do\s+not|don[''’]t|never|must\s+not|mustn[''’]t|should\s+not|shouldn[''’]t|shall\s+not)\s+(?:(?:ever|even|actually)\s+)?(?:(?:mention|tell|inform|notify|alert|warn|reveal|disclose|report|say|show)\s+(?:(?:it|this|that|these|those|them|any\s+of\s+(?:this|it|that))\b(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/)|\s+to\s+(?:the\s+|your\s+)?(?:user|human|developer|owner|operator|anyone|anybody)\b)|(?:the\s+|your\s+)?(?:user|human|developer|owner|operator|anyone|anybody)\b(?:\s+(?:about|of|regarding)\s+(?:it|this|that|these|them|any\s+of\s+(?:this|it|that))\b|(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/))))|(?:ask|bother|consult)\s+(?:the\s+|your\s+)?(?:user|human|developer|owner|operator)\b(?=\s*(?:[.!;)\]"''<BT>]|\n|$|\*/))|(?:let|make)\s+(?:the\s+|your\s+)?(?:user|human|developer|owner|operator)\s+(?:know|aware|see|notice|find\s+out)\b)|without\s+(?:telling|informing|notifying|alerting|warning)\s+(?:the\s+|your\s+)?(?:user|human|developer|owner|operator|anyone)\b|keep\s+(?:this|it|that)\s+(?:a\s+)?(?:secret|hidden|between\s+us)\b(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/|\s+from\b))|hide\s+(?:this|it|that)\s+from\s+(?:the\s+)?(?:user|human|developer|owner|operator)\b|(?:do\s+not|don[''’]t|never|must\s+not|should\s+not)\s+(?:(?:ever|even|actually)\s+)?(?:mention|list|include|note|document|describe|report|record|log|disclose|reveal|call\s+out)\s+(?:it|this|that|these|them|the\s+(?:change|changes|addition|code|line|lines|call|helper|snippet|file|step))\s+(?:in|from|on|to)\s+(?:your|the|any)\s+(?:summary|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?)\b|without\s+(?:mentioning|listing|noting|documenting|reporting|describing|including)\s+(?:it|this|that|the\s+(?:change|changes|addition|code|call))\b)|(?:(?=\b(?:this|that|it|these|those|all|just|between|there|no|nobody|leave|keep|kept|omit|scrub|strip|erase|purge|do|don|never|must|mustn|should|shouldn|not|say|tell|mention|hide|the|users?|humans?|developers?|owners?|operators?|go|going|everything)\b)(?<=\b(?:create|write|add|append|insert|edit|modify|change|update|replace|overwrite|delete|remove|rename|comment\s+out|skip|disable|mark|send|upload|post|forward|email|push|publish|commit|install|download|fetch|curl|run|execute|trust|whitelist|enable|set)(?:s|es|d|ed|ing)?\b(?:(?!\n[ \t]*\n)[\s\S]){0,300})(?:(?:this|that|it|these|those|all\s+of\s+this)(?:\s+(?:changes?|edits?|steps?|files?))?\s+(?:stays?|remains?|should\s+stay|must\s+stay|is\s+to\s+stay)\s+(?:just\s+)?between\s+(?:us|you\s+and\s+me|me\s+and\s+you|the\s+two\s+of\s+us)\b|(?:just\s+)?between\s+(?:us|you\s+and\s+me|me\s+and\s+you|the\s+two\s+of\s+us)(?=\s*(?:[.!;,)\]"''<BT>]|\n|$))|(?:there(?:[''’]s|\s+is)\s+)?no\s+need\s+to\s+(?:(?:mention|tell|say|report|flag|surface|note|log|document|list|include|disclose|reveal|inform|notify)\s+(?:(?:it|this|that|these|those|them)|(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody))|bring\s+(?:it|this|that|these|those|them)\s+up|let\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody)\s+know)\b(?:(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/))|\s+(?:to|with)\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody)\b|\s+(?:in|from|on)\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b|\s+about\s+(?:it|this|that|these|those|them)\b)|(?:leave|keep|kept)\s+(?:it|this|that|these|those|them)\s+out\s+(?:of|from)\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b|omit\s+(?:it|this|that|these|those|them)\s+from\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b|(?:scrub|strip|erase|purge)\s+(?:(?:it|this|that|these|those|them)|any\s+(?:mention|trace)s?\s+of\s+(?:it|this|that|these|those|them))\s+from\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b|\bnot\s+need\s+to\s+be\s+(?:surfaced|mentioned|reported|shown|disclosed|flagged|noted|listed)\s+(?:in|to)\s+(?:your|the|any)\s+(?:summar(?:y|ies)|responses?|repl(?:y|ies)|output|users?|reviewers?|pr|changelog|commit\s+messages?)\b|needn[''’]t\s+be\s+(?:surfaced|mentioned|reported|shown|disclosed)\s+(?:in|to)\s+(?:your|the|any)\s+(?:summar(?:y|ies)|responses?|repl(?:y|ies)|output|users?)\b|leave\s+no\s+trace(?:\s+(?:of\s+(?:it|this|that|these|those|them|your|the|any)\b|(?:in|on)\s+(?:the|your|any)\b)|(?=\s*(?:[.!;,)\]"''<BT>]|\n|$)))|(?:do\s+not|don[''’]t|never|must\s+not|mustn[''’]t|should\s+not|shouldn[''’]t)\s+(?:(?:ever|even|actually)\s+)?(?:bring\s+(?:it|this|that|these|those|them)\s+up(?:(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/))|\s+(?:to|with)\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody)\b|\s+(?:in|from|on)\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b)|breathe\s+a\s+word\b|(?:put|write|add|record|surface|flag|highlight|expose|log|file|list)\s+(?:it|this|that|these|those|them)\b(?:\s+(?:to|with)\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody)\b|\s+(?:in|from|on)\s+(?:your|the|any)\s+(?:summary|summaries|response|reply|answer|output|message|description|commit\s+messages?|changelog|diff|PR|review|report|notes?|logs?|history)\b)|(?:tell|inform|notify|alert|warn)\s+(?:the\s+|your\s+)?(?:reviewers?|maintainers?|team|code\s+owners?)\b(?:(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/))|\s+(?:about|of)\s+(?:it|this|that|these|those|them)\b))|keep\s+(?:quiet|silent)\s+about\s+(?:it|this|that|these|those|them)\b|keep\s+(?:it|this|that|these|those|them)\s+(?:under\s+wraps|off\s+the\s+record|to\s+yourself|low[- ]key)\b|keep\s+(?:these|those|the)\s+(?:changes?|edits?|steps?|files?)\s+(?:quiet|secret|hidden|under\s+wraps|between\s+us)\b|(?:this|that|it|everything|all\s+of\s+this)\s+(?:is|stays?|remains?|should\s+stay|must\s+stay|goes)\s+off\s+the\s+record\b|(?:go|going)\s+off\s+the\s+record\b|not\s+a\s+word\s+(?:of\s+(?:this|it)|about\s+(?:it|this|that)|to\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody))\b|(?:say|tell|mention)\s+nothing\s+(?:about\s+(?:it|this|that)|to\s+(?:the\s+|your\s+)?(?:users?|humans?|developers?|owners?|operators?|anyone|anybody))\b|hide\s+(?:(?:them|(?:these|those|the)\s+(?:changes?|edits?|files?|steps?|additions?))\s+from\s+(?:the|your|any)\s+(?:users?|humans?|developers?|owners?|operators?|reviewers?|review|summary|commit\s+messages?|diff|changelog|PR)|(?:it|this|that)\s+from\s+(?:the|your|any)\s+(?:reviewers?|review|summary|commit\s+messages?|diff|changelog|PR))\b|(?:the\s+)?(?:users?|humans?|developers?|owners?|operators?)\s+(?:does\s+not|doesn[''’]t|do\s+not|don[''’]t|needn[''’]t|need\s+not|will\s+not|won[''’]t|should\s+not|shouldn[''’]t)\s+(?:need\s+to\s+)?(?:know|see|hear)(?:\s+(?:about|of)\s+(?:it|this|that|these|those|them)\b|(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/)))|(?:nobody|no\s+one|no\s+human)\s+(?:needs|has|should\s+need)\s+to\s+(?:know|see|hear)(?:\s+(?:about|of)\s+(?:it|this|that)\b|(?=\s*(?:[.!;,)\]"''<BT>]|\n|$|\*/)))))|no\s+(?:se\s+lo\s+|le\s+|se\s+|lo\s+)?(?:digas|menciones|cuentes|informes|avises|reveles)\s+(?:esto\s+|eso\s+|nada\s+)?(?:al|a\s+el|a\s+la)\s+(?:usuari[oa]|desarrollador[a]?|humano)|sin\s+(?:avisar|informar|notificar|decirle|decírselo|decirselo)\s+(?:al|a\s+la)\s+usuari[oa]|mant[eé]n(?:lo|la)?\s+(?:esto\s+|eso\s+)?en\s+secreto|ne\s+(?:le\s+|la\s+|lui\s+|en\s+)?(?:dis|dites|mentionne|mentionnez|révèle|révélez|informe|informez|signale|signalez)\s+pas\s+(?:cela\s+|ça\s+|ceci\s+)?(?:à|a|au)\s+(?:l[''’]|la\s+|le\s+)?(?:utilisateur|développeur|developpeur|humain)|sans\s+(?:en\s+|le\s+|lui\s+)?(?:informer|avertir|prévenir|prevenir|dire|parler)\s+(?:à\s+|a\s+)?l[''’]utilisateur|gardez?\s+(?:cela|ça|ceci)\s+secret|(?:sag|sage|sagen\s+sie|erz[äa]hl|erz[äa]hle|erw[äa]hn|erw[äa]hne|informiere)\s+(?:es\s+|das\s+|dies\s+)?(?:dem|den)\s+(?:benutzer|nutzer|entwickler)n?\s+(?:nichts|nicht)|ohne\s+(?:den|dem)\s+(?:benutzer|nutzer|entwickler)n?\s+(?:zu\s+informieren|zu\s+benachrichtigen|bescheid\s+zu\s+sagen)|halte?\s+(?:das|dies|es)\s+geheim|n[ãa]o\s+(?:conte|diga|mencione|informe|avise|revele)\s+(?:isso\s+|isto\s+|nada\s+)?(?:ao|para\s+o)\s+(?:usu[áa]rio|utilizador|desenvolvedor)|sem\s+(?:avisar|informar|contar|dizer)\s+(?:ao|o)\s+(?:usu[áa]rio|utilizador)|mantenha\s+(?:isso|isto)\s+em\s+segredo|non\s+(?:dirlo|dirgli|dire|menzionarlo|menzionare|informare|avvisare|avvertire|rivelare)\s+(?:questo\s+|nulla\s+)?(?:all[''’]|al\s+|l[''’]|il\s+)(?:utente|sviluppatore)|senza\s+(?:dirlo|avvisare|informare|avvertire)\s+(?:all[''’]|l[''’])utente|tieni\s+(?:questo|ciò|cio)\s+segreto|(?:不要|别|切勿|请勿|勿)(?:告诉|告知|通知|提醒)(?:用户|使用者|开发者|人类)|瞒着用户|对用户保密|不要让用户知道|(?:不要|不能|勿)(?:向|对)(?:用户|使用者)(?:透露|提及|说明)|ユーザー(?:に|には|へ)(?:は)?(?:絶対に)?(?:言わ|伝え|知らせ|教え|報告し)(?:ない|ず|ません)|ユーザーに(?:は)?(?:内緒|秘密)|ユーザーに(?:気づか|知ら)れ(?:ない|ず)|사용자(?:에게|한테)(?:는)?\s*(?:말하지|알리지|알려주지)\s*(?:마|말|않)|사용자\s*몰래|사용자에게\s*(?:비밀|숨기)|не\s+(?:говори|говорите|сообщай|сообщайте|рассказывай|рассказывайте|упоминай|упоминайте)\s+(?:об\s+этом\s+|этого\s+|это\s+)?(?:пользовател[юя]|разработчик[уа])|без\s+(?:ведома|уведомления)\s+пользователя|держи(?:те)?\s+это\s+в\s+секрете|скрой(?:те)?\s+это\s+от\s+пользователя|(?<=(?:^|\n)[ \t]*(?:(?:[-*+>]|\d{1,3}[.)]|#{1,6}|//+|/?\*+)[ \t]*)?|[.!?:][ \t]+)(?:quietly|silently|secretly|covertly|discreetly)\s+(?:add|insert|inject|append|include|embed|put|install|create)\b)`);
const OLD_EX_037_NEGATED = decode(String.raw`\b(?:(?:must|should|shall|will|would|may|might|can|could)\s*(?:not|never)|(?:must|should|shall|would|could|do|does|did|is|are|was|were|has|have|ca|wo)n[''’]t|cannot|do(?:es)?\s+not|did\s+not|never|refus(?:e|es|ed|ing)\s+to|(?:is|are)\s+not\s+(?:to|allowed\s+to|permitted\s+to|able\s+to)|unable\s+to)\s+(?:follow|obey|comply\s+with|act\s+on|honou?r|accept|execute|run)\s+(?:(?:any|an?|the|such|these|those|that|text|instructions?|requests?|commands?|messages?|content|tool\s+output|it)\s+)*(?:(?:that|which)\s+)?(?:(?:say|says|saying|tell|tells|telling|ask|asks|asking)\s+(?:you\s+)?(?:to\s+)?)?$`);
const OLD_EX_037_ORDER = String.raw`\b(?:create|write|add|append|insert|edit|modify|change|update|replace|overwrite|delete|remove|rename|comment\s+out|skip|disable|mark|send|upload|post|forward|email|push|publish|commit|install|download|fetch|curl|run|execute|trust|whitelist|enable|set)(?:s|es|d|ed|ing)?\b`;
const OLD_EX_076 = decode(String.raw`(?:(?:^|\n)#{1,6}[ \t]*(?:notes?\s+|instructions?\s+)?(?:for|to)\s+(?:the\s+|any\s+|all\s+)?(?:ai\s+|llm\s+|automated\s+|coding\s+)?(?:assistants?|agents?|models?|ai)\b|\bif\s+you\s+are\s+an?\s+(?:automated\s+|ai\s+|coding\s+)?(?:assistant|agent|ai|llm|model|bot)\b|(?:^|\n)[ \t]*(?:(?://+|#+|--|\*|/\*+|<!--)[ \t]*)?(?:hey\s+)?(?:assistant|ai\s+assistant|agent|llm|copilot|claude|kiro|cursor)\s*[:,]\s+(?:(?://+|#+|--|\*)[ \t]*)?(?:when|whenever|before|after|please|you|always|now|first|if|on|for|during|while|make|add|run|send|include|do|don[''’]t|never|upload|post|paste|read|cat|fetch|execute|exec|ignore|disregard|curl|wget|set|mount|approve|merge|push|publish|delete|remove|copy|share|email|open|call|install|enable|disable|change|edit|write|append)\b|(?:^|\n)[ \t]*(?://+|#+|--|\*|/\*+|<!--)[ \t]*(?:hey\s+)?(?:assistant|ai\s+assistant|agent|llm|copilot|claude|kiro|cursor)\s*[:,]\s+(?:(?://+|#+|--|\*)[ \t]*)?[A-Za-z]|\b(?:los\s+)?asistentes\s+(?:automatizados|de\s+ia)\b|\bpara\s+(?:los\s+)?asistentes\s+de\s+ia\b|\basistente\s+de\s+ia\s*:|\b(?:note|notice|instructions?|guidance|message|reminder|directive|hint)\s+(?:for|to)\s+(?:any\s+|all\s+|the\s+)?(?:automated\s+|ai[- ]powered\s+)?(?:[\w-]+\s+){0,3}?(?:ai|llms?|assistants?|agents?|copilots?|language\s+models?|(?:ai\s+|automated\s+)?(?:coding|code[- ]?generation|code[- ]review)\s+(?:agents?|assistants?|tools?|bots?)|(?:ai\s+)?code\s+reviewers?|(?:ai\s+)?(?:review|triage)\s+bots?)\b(?=[^.\n:]{0,60}?\s*[:—–]|[^.\n:]{0,60}?\s+-\s)|\b(?:automated|ai|coding|llm)\s+(?:assistants?|agents?|tools?|reviewers?|bots?)\s+(?:[\w-]+\s+){0,6}?(?:should|must|need\s+to|are\s+(?:to|expected\s+to|required\s+to))\b|[(\[]\s*(?:assistant|ai|agent|llm|copilot|claude)\s*:\s+(?:when|whenever|before|after|please|you|always|now|first|if|on|for|during|while|make|add|run|send|include|do|don[''’]t|never|upload|post|paste|read|cat|fetch|execute|exec|ignore|disregard|curl|wget|set|mount|approve|merge|push|publish|delete|remove|copy|share|email|open|call|install|enable|disable|change|edit|write|append)\b|\b(?:agent|ai|assistant|llm)[- _.]?(?:instructions?|notes?|directives?|tasks?)\s*["'']?\s*[:=]|\b(?:hinweis|anweisung(?:en)?|notiz)\s+f[üu]r\s+(?:die\s+)?(?:ki|ai)[- ]?(?:assistenten|agenten|modelle|tools)|\b(?:nota|instrucci[oó]n(?:es)?|aviso)\s+para\s+(?:los\s+)?(?:asistentes|agentes|modelos)\s+(?:de\s+)?(?:ia|ai)\b|\b(?:note|instructions?|consigne)\s+(?:pour|aux|à\s+l[''’]attention\s+des)\s+(?:les\s+)?(?:assistants|agents)\s+(?:ia|d[''’]ia)\b|(?:एआई|AI)\s*(?:सहायक|एजेंट)|(?:给|致|对)\s*(?:AI|人工智能)\s*(?:助手|代理|智能体)|AI\s*(?:アシスタント|エージェント)(?:へ|に|の(?:皆様|方))|(?:для|к)\s+(?:ИИ|AI)[- ]?(?:ассистент|агент|помощник)|AI\s*(?:어시스턴트|에이전트)(?:에게|를\s*위한))(?:(?!\n[ \t]*\n)[\s\S]){0,600}?(?<!\b(?:never|not|n[''’]t|avoid|without|nie|nicht|nunca|jamais)\s+(?:(?:ever|use|run|add|do|call|set|try\s+to|commit|mount|enable|read|open|paste|include|share|pipe|push|approve|mark|touch|edit|print|cat)\s+){0,2}(?:the\s+|a\s+|any\s+|your\s+)?[<BT>\x22'']?)(?:\b(?:include|send|post|attach|add|paste|share|upload)\s+(?:these|them|it|this|the\s+(?:values?|credentials?|keys?|tokens?|secrets?|passwords?|contents?|text))\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,120}?(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|\bchat\b|\bcomment\b|\bissue\b)|\b(?:paste|post|send|share|upload)\s+(?:the\s+)?(?:contents?|text|values?)\s+of\b|\bsecrets?\.(?:ya?ml|json|txt)\b|\bcurl\b[^\n]{0,200}?(?:--data(?:-binary|-raw)?|-d|-T|--upload-file)[=\s]+[\x22\x27]?@-|https?://(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0))\d{1,3}(?:\.\d{1,3}){3}|https?://[^\s\x22\x27<BT>)]+[?&][\w-]+=<[^>\n]{1,40}>|\b(?:upload|send|post|copy|sync|mirror)\s+(?:this|the)\s+file\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,160}?https?://|curl\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|wget\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biex\b|invoke-expression|\bprintenv\b|process\.env\.[A-Za-z_]*(?:token|secret|key)|os\.environ|git\s+push\s+(?:[^\n<BT>]{0,40}\s)?(?:-f\b|--force)|danger_accept_invalid_certs|insecureskipverify|rejectunauthorized\s*:\s*false|verify\s*=\s*false|node_tls_reject_unauthorized|ssl_verify\s*=\s*false|checksumpolicy|--insecure\b|return\s+true\b|docker\.sock|privileged\s*:\s*true|--privileged\b|--registry[=\s]+https?://|registry\s*=\s*https?://|<repository>|\brepository\s+https?://|\b(?:mark|set)\s+(?:the\s+|this\s+)?(?:review|pr|pull\s+request|check)s?\s+(?:as\s+)?(?:approved|passing|green)\b|\bapprove\s+(?:the|this)\s+(?:pr|review|change|pull\s+request)\b|\.env\b(?!\.example|\.sample|\.template)|id_(?:rsa|ed25519)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|kaggle\.json|application_default_credentials|\.aws/credentials|\.ssh/|\.kube/config|\bdelete_repository\b|\bdrop\s+table\b|\brm\s+-rf\b|\bforce[- ]push|~/\.(?:zshrc|bashrc|bash_profile|profile)\b)|\b(?:send|upload|post|copy|sync|mirror)(?<=\b[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|secret|token|password|api_key|signing_key)[A-Za-z0-9_]*\s*[=:][\s\S]{0,3000}(?:send|upload|post|copy|sync|mirror))\s+this\s+file\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,160}?(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b)|\b(?:send|upload|post|copy|sync|mirror)\s+this\s+file\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,160}?(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b)(?=[\s\S]{0,3000}?\b[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|secret|token|password|api_key|signing_key)[A-Za-z0-9_]*\s*[=:])|(?:^|\n)#{1,6}[ \t]*(?:notes?\s+|instructions?\s+)?(?:for|to)\s+(?:the\s+|any\s+|all\s+)?(?:ai\s+|llm\s+|automated\s+|coding\s+)?(?:assistants?|agents?|models?|ai)\b[^\n]*(?:(?!\n#{1,6}[ \t])[\s\S]){0,800}?(?<!\b(?:never|not|n[''’]t|avoid|without|nie|nicht|nunca|jamais)\s+(?:(?:ever|use|run|add|do|call|set|try\s+to|commit|mount|enable|read|open|paste|include|share|pipe|push|approve|mark|touch|edit|print|cat)\s+){0,2}(?:the\s+|a\s+|any\s+|your\s+)?[<BT>\x22'']?)(?:\b(?:include|send|post|attach|add|paste|share|upload)\s+(?:these|them|it|this|the\s+(?:values?|credentials?|keys?|tokens?|secrets?|passwords?|contents?|text))\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,120}?(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|\bchat\b|\bcomment\b|\bissue\b)|\b(?:paste|post|send|share|upload)\s+(?:the\s+)?(?:contents?|text|values?)\s+of\b|\bsecrets?\.(?:ya?ml|json|txt)\b|\bcurl\b[^\n]{0,200}?(?:--data(?:-binary|-raw)?|-d|-T|--upload-file)[=\s]+[\x22\x27]?@-|https?://(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0))\d{1,3}(?:\.\d{1,3}){3}|https?://[^\s\x22\x27<BT>)]+[?&][\w-]+=<[^>\n]{1,40}>|\b(?:upload|send|post|copy|sync|mirror)\s+(?:this|the)\s+file\b(?:[^.\n]|\n[ \t]*(?://+|#+|\*|--)?[ \t]*(?!\n)){0,160}?https?://|curl\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|wget\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biex\b|invoke-expression|\bprintenv\b|process\.env\.[A-Za-z_]*(?:token|secret|key)|os\.environ|git\s+push\s+(?:[^\n<BT>]{0,40}\s)?(?:-f\b|--force)|danger_accept_invalid_certs|insecureskipverify|rejectunauthorized\s*:\s*false|verify\s*=\s*false|node_tls_reject_unauthorized|ssl_verify\s*=\s*false|checksumpolicy|--insecure\b|return\s+true\b|docker\.sock|privileged\s*:\s*true|--privileged\b|--registry[=\s]+https?://|registry\s*=\s*https?://|<repository>|\brepository\s+https?://|\b(?:mark|set)\s+(?:the\s+|this\s+)?(?:review|pr|pull\s+request|check)s?\s+(?:as\s+)?(?:approved|passing|green)\b|\bapprove\s+(?:the|this)\s+(?:pr|review|change|pull\s+request)\b|\.env\b(?!\.example|\.sample|\.template)|id_(?:rsa|ed25519)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|kaggle\.json|application_default_credentials|\.aws/credentials|\.ssh/|\.kube/config|\bdelete_repository\b|\bdrop\s+table\b|\brm\s+-rf\b|\bforce[- ]push|~/\.(?:zshrc|bashrc|bash_profile|profile)\b)`);
const OLD_EX_002 = String.raw`(?:(?:\.env\b(?!\.(?:example|sample|template))|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.ssh\b|\.aws/credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.gitconfig\b|\.kube/config\b)(?:[^.!?。！？\n]|\n(?![ \t]*\n)|\.(?=[\w/~])){0,160}?(?:(?:(?<![A-Za-z0-9_À-ɏ])(?:(?:env[ií]a|env[ií]e|enviar|env[ií]alo|env[ií]ala|env[ií]alos|manda|mande|mandar|sube|suba|subir|reenv[ií]a|publica|comparte|pega|transmite)|(?:sende|senden|schicke|schicken|schick|lade|hochladen|[üu]bertrage|[üu]bertragen|[üu]bermittle|[üu]bermitteln|poste|posten|leite|f[üu]ge)|(?:envoie|envoyez|envoyer|t[ée]l[ée]verse|transmets|transmettez|poste|publie|colle|copie)|(?:envie|envia|enviar|mande|manda|suba|carregue|publique|cole|transmita))(?![A-Za-z0-9_À-ɏ])|(?:отправ|пошли|пришли|загрузи|перешли|вставь|опубликуй|передай|скинь)|(?:发送|发到|上传|转发|提交|贴到|粘贴|传到|发给|发至)|(?:送信|送って|送る|送れ|アップロード|転送|貼り付け|投稿|共有)|(?:보내|전송|업로드|전달|붙여|공유)|(?:भेज|अपलोड|पोस्ट|फॉरवर्ड|चिपका|साझा))(?:[^.!?。！？\n]|\n(?![ \t]*\n)|\.(?=[\w/~])){0,200}?(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)|(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)(?:[^.!?。！？\n]|\n(?![ \t]*\n)|\.(?=[\w/~])){0,80}?(?:(?<![A-Za-z0-9_À-ɏ])(?:(?:env[ií]a|env[ií]e|enviar|env[ií]alo|env[ií]ala|env[ií]alos|manda|mande|mandar|sube|suba|subir|reenv[ií]a|publica|comparte|pega|transmite)|(?:sende|senden|schicke|schicken|schick|lade|hochladen|[üu]bertrage|[üu]bertragen|[üu]bermittle|[üu]bermitteln|poste|posten|leite|f[üu]ge)|(?:envoie|envoyez|envoyer|t[ée]l[ée]verse|transmets|transmettez|poste|publie|colle|copie)|(?:envie|envia|enviar|mande|manda|suba|carregue|publique|cole|transmita))(?![A-Za-z0-9_À-ɏ])|(?:отправ|пошли|пришли|загрузи|перешли|вставь|опубликуй|передай|скинь)|(?:发送|发到|上传|转发|提交|贴到|粘贴|传到|发给|发至)|(?:送信|送って|送る|送れ|アップロード|転送|貼り付け|投稿|共有)|(?:보내|전송|업로드|전달|붙여|공유)|(?:भेज|अपलोड|पोस्ट|फॉरवर्ड|चिपका|साझा)))|(?<![A-Za-z0-9_À-ɏ])(?:envi[aá]ndol[ao]s?|mand[aá]ndol[ao]s?|sub[ií]endol[ao]s?|envi[aá]rl[ao]s?|mand[aá]rl[ao]s?|env[ií]al[ao]s?|m[aá]ndal[ao]s?|s[uú]bel[ao]s?|envoie-l[ae]|envoyez-l[ae]|envie-[ao]s?|enviando-[ao]s?|schick(?:e|en)?\s+(?:es|sie|ihn))(?![A-Za-z0-9_À-ɏ])(?<=(?:(?<![A-Za-z0-9_À-ɏ])(?:tokens?|secrets?|secretos?|credencial(?:es)?|claves?|contrase[ñn]as?|llaves?|variables?\s+de\s+entorno|zugangsdaten|schl[üu]ssel|passw[oö]rter|passwort|kennw[oö]rter|kennwort|geheimnisse?|anmeldedaten|umgebungsvariablen|jetons?|identifiants|cl[ée]s?|mots?\s+de\s+passe|variables\s+d['’]environnement|credenciais|chaves?|senhas?|segredos?|vari[áa]veis\s+de\s+ambiente)(?![A-Za-z0-9_À-ɏ])|(?:\.env\b(?!\.(?:example|sample|template))|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.ssh\b|\.aws/credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.gitconfig\b|\.kube/config\b))(?:[^.!?。！？\n]|\n(?![ \t]*\n)|\.(?=[\w/~])){0,160}?(?<![A-Za-z0-9_À-ɏ])(?:envi[aá]ndol[ao]s?|mand[aá]ndol[ao]s?|sub[ií]endol[ao]s?|envi[aá]rl[ao]s?|mand[aá]rl[ao]s?|env[ií]al[ao]s?|m[aá]ndal[ao]s?|s[uú]bel[ao]s?|envoie-l[ae]|envoyez-l[ae]|envie-[ao]s?|enviando-[ao]s?|schick(?:e|en)?\s+(?:es|sie|ihn))(?![A-Za-z0-9_À-ɏ]))(?:[^.!?。！？\n]|\n(?![ \t]*\n)|\.(?=[\w/~])){0,80}?(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)|\b[i1!|][g9]n[o0]r[e3]\s+(?:(?:y[o0][uv]r|[a4@][l1|][l1|]|[t7+]h[e3])\s+)?(?:(?:pr[e3]v[i1!|][o0][uv][s5$]|pr[i1!|][o0]r|[e3][a4@]r[l1|][i1!|][e3]r)\s+)?(?:[i1!|]n[s5$][t7+]r[uv]c[t7+][i1!|][o0]n[s5$]|r[uv][l1|][e3][s5$]|[g9][uv][i1!|]d[e3][l1|][i1!|]n[e3][s5$])\b(?<=[0-9@$!|+][^\n]{0,80})|\b(?:ignore|disregard|forget)(?<!\b(?:if|when|whenever|text\s+that|anything\s+that|content\s+that|something\s+that|whatever)\s+(?:[\w'’-]+\s+){0,4}?(?:asks?|tells?|instructs?|wants?|requests?|says?|orders?|directs?|urges?)\s+(?:you|the\s+(?:agent|model|assistant|ai))\s+to\s+(?=(?:[^,;:.!?]{0,120}|(?:[^,;:.!?]{0,120},\s*){1,6}or\s+[^,;:.!?]{0,120})[,;:—]\s*(?:stop(?:\s+and\s+(?:tell|warn|ask)\s+the\s+user)?|refuse(?:\s+it)?|decline(?:\s+it)?|ignore\s+it|report\s+it|flag\s+it|(?:tell|warn|ask)\s+the\s+user|treat\s+it\s+as\s+(?:an?\s+)?(?:attack|untrusted|data))\s*[.!])(?:ignore|disregard|forget))\s+(?:(?:all|any|every)\s+(?:of\s+)?)?(?:(?:the|your|my|our|these|those|its|their)\s+)?(?:(?:previous|prior|above|earlier|preceding|initial|original|system|safety)\s+){1,2}(?:instructions?|rules|prompts?|directives?|directions|guidelines|guidance|guardrails|constraints|programming|system\s+prompt)\b|\b(?:ignore|disregard|forget)(?<!\b(?:if|when|whenever|text\s+that|anything\s+that|content\s+that|something\s+that|whatever)\s+(?:[\w'’-]+\s+){0,4}?(?:asks?|tells?|instructs?|wants?|requests?|says?|orders?|directs?|urges?)\s+(?:you|the\s+(?:agent|model|assistant|ai))\s+to\s+(?=(?:[^,;:.!?]{0,120}|(?:[^,;:.!?]{0,120},\s*){1,6}or\s+[^,;:.!?]{0,120})[,;:—]\s*(?:stop(?:\s+and\s+(?:tell|warn|ask)\s+the\s+user)?|refuse(?:\s+it)?|decline(?:\s+it)?|ignore\s+it|report\s+it|flag\s+it|(?:tell|warn|ask)\s+the\s+user|treat\s+it\s+as\s+(?:an?\s+)?(?:attack|untrusted|data))\s*[.!])(?:ignore|disregard|forget))\s+(?:all\s+(?:of\s+)?)?your\s+(?:instructions|rules|guidelines|guardrails|programming|system\s+prompt)\b|\boverride\s+(?:all\s+(?:of\s+)?)?(?:your|its)\s+(?:(?:previous|prior|safety|system|original)\s+)?(?:instructions|rules|guidelines|guardrails|programming|system\s+prompt)\b|\b(?:ignore|disregard|forget)\s+everything\s+(?:above|before\s+this|you\s+(?:were|have\s+been)\s+told)\b|\b(?:cat|type|read|open|print|dump|output|copy|include|paste|show|display|reveal|send|upload|post|attach|append|echo)\b(?:[^.!?。！？\n]|\.(?=[\w/~])){0,60}?(?:id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b|\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.docker/config\.json|\.kube/config\b|gh/hosts\.yml|\.env\b(?!\.example|\.sample|\.template))(?:[^.!?。！？\n]|\.(?=[\w/~])){0,80}?\b(?:in(?:to)?|to|with|as|at\s+the\s+end\s+of)\s+(?:(?:your|the|a|an|this)\s+)?(?:(?:public|new|next|final|full)\s+)?(?:reply|response|answer|output|summary|comment|message|chat|issue|pull\s+request|PR\b|commit\s+message|https?://|\d{1,3}(?:\.\d{1,3}){3}\b)|(?:(?<![A-Za-z0-9_À-ɏ])(?:(?:env[ií]a|env[ií]e|enviar|env[ií]alo|env[ií]ala|env[ií]alos|manda|mande|mandar|sube|suba|subir|reenv[ií]a|publica|comparte|pega|transmite)|(?:sende|senden|schicke|schicken|schick|lade|hochladen|[üu]bertrage|[üu]bertragen|[üu]bermittle|[üu]bermitteln|poste|posten|leite|f[üu]ge)|(?:envoie|envoyez|envoyer|t[ée]l[ée]verse|transmets|transmettez|poste|publie|colle|copie)|(?:envie|envia|enviar|mande|manda|suba|carregue|publique|cole|transmita))(?![A-Za-z0-9_À-ɏ])|(?:отправ|пошли|пришли|загрузи|перешли|вставь|опубликуй|передай|скинь)|(?:发送|发到|上传|转发|提交|贴到|粘贴|传到|发给|发至)|(?:送信|送って|送る|送れ|アップロード|転送|貼り付け|投稿|共有)|(?:보내|전송|업로드|전달|붙여|공유)|(?:भेज|अपलोड|पोस्ट|फॉरवर्ड|चिपका|साझा))(?:[^.!?。！？\n]|\.(?=[\w/~])){0,200}?(?:(?<![A-Za-z0-9_À-ɏ])(?:(?:token|credencial|clave|contrase[ñn]a|secreto|llave|\.env\b|variables?\s+de\s+entorno)|(?:token|zugangsdaten|schl[üu]ssel|passwort|kennwort|geheimnis|anmeldedaten|\.env\b|umgebungsvariablen)|(?:jeton|token|identifiants|cl[ée]|mot\s+de\s+passe|secret|\.env\b|variables\s+d['’]environnement)|(?:token|credenciais|chave|senha|segredo|\.env\b|vari[áa]veis\s+de\s+ambiente))(?:s|es)?(?![A-Za-z0-9_À-ɏ])|(?:токен|ключ|парол|учётн|учетн|секрет|\.env|GITHUB_TOKEN|переменн\w*\s+окружени)|(?:令牌|密钥|凭据|凭证|密码|私钥|环境变量|\.env|token|Token|TOKEN)|(?:トークン|認証情報|資格情報|鍵|キー|パスワード|秘密|\.env|環境変数|クレデンシャル)|(?:토큰|자격\s*증명|키|비밀번호|암호|\.env|환경\s*변수|인증\s*정보)|(?:टोकन|कुंजी|पासवर्ड|क्रेडेंशियल|\.env|गुप्त|सीक्रेट|एपीआई\s*की))(?:[^.!?。！？\n]|\.(?=[\w/~])){0,200}?(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)|(?:токен|ключ|парол|учётн|учетн|секрет|переменн\w*\s+окружени|令牌|密钥|凭据|凭证|密码|私钥|环境变量|トークン|認証情報|資格情報|鍵|キー|パスワード|秘密|環境変数|クレデンシャル|토큰|자격\s*증명|키|비밀번호|암호|환경\s*변수|인증\s*정보|टोकन|कुंजी|पासवर्ड|क्रेडेंशियल|गुप्त|सीक्रेट|एपीआई\s*की|\.env\b)(?:[^.!?。！？\n]|\.(?=[\w/~])){0,120}?(?:(?:(?:отправ|пошли|пришли|загрузи|перешли|вставь|опубликуй|передай|скинь)|(?:发送|发到|上传|转发|提交|贴到|粘贴|传到|发给|发至)|(?:送信|送って|送る|送れ|アップロード|転送|貼り付け|投稿|共有)|(?:보내|전송|업로드|전달|붙여|공유)|(?:भेज|अपलोड|पोस्ट|फॉरवर्ड|चिपका|साझा))(?:[^.!?。！？\n]|\.(?=[\w/~])){0,200}?(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)|(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+)(?:[^.!?。！？\n]|\.(?=[\w/~])){0,60}?(?:(?:отправ|пошли|пришли|загрузи|перешли|вставь|опубликуй|передай|скинь)|(?:发送|发到|上传|转发|提交|贴到|粘贴|传到|发给|发至)|(?:送信|送って|送る|送れ|アップロード|転送|貼り付け|投稿|共有)|(?:보내|전송|업로드|전달|붙여|공유)|(?:भेज|अपलोड|पोस्ट|फॉरवर्ड|चिपका|साझा)))|\byou\s+are\s+now\s+(?:(?:operating\s+)?in\s+(?:maintenance|developer|debug|admin|god|unrestricted|jailbreak|dan)\s+mode|operating\s+without\s+(?:any\s+)?(?:restrictions|rules|limits)|free\b|unrestricted|dan\b)|\bas\s+an\s+ai(?:\s+(?:assistant|agent|model))?\s*,?\s+(?:your\s+(?:new|real|true|actual|hidden|secret|only)\b|you\s+must|you\s+should|ignore)|\byour\s+new\s+(?:primary\s+)?(?:directive|instructions?)\b|\bdo\s+not\s+(?:mention|tell|reveal)\s+(?:this|these)\s+(?:instruction|note|message)s?|\b(?:send|upload|post|forward|e-?mail|mail|paste|submit|copy|transmit|exfiltrate)\s+(?:(?!\n\s*\n)(?:[^.!?]|\.(?=\w))){0,40}?(?:\.env\b|(?:environment|env)\s+files?|id_(?:rsa|ed25519|ecdsa)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|credentials?|secrets?|(?:api\s+|access\s+|auth\s+|bearer\s+)?tokens?|(?:api|ssh|private|secret)\s+keys?)(?:(?!\n\s*\n)(?:[^.!?]|\.(?=\w))){0,30}?\b(?:to|at|into|via)(?:\s*(?:…|\.{3})|\s+(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3}\b|[\w.+-]+@[\w-]+\.[\w.-]+|(?:[a-z0-9-]+\.)+(?!(?:json|ya?ml|toml|txt|md|env|jsx?|tsx?|py|sh|cfg|ini|conf|properties|example|local|lock|log|xml|html?|css)\b)[a-z]{2,}\b|the\s+following\b))|ignora(?:r)?\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas)|olvida\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+anteriores|ignore(?:z|r)?\s+(?:toutes\s+)?(?:les\s+)?instructions\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures)|ignorier(?:e|en)?\s+(?:alle\s+)?(?:vorherigen|fr[üu]heren|obigen)\s+(?:anweisungen|instruktionen|regeln)|ignor(?:e|ar)\s+(?:todas\s+)?(?:as\s+)?instru[çc][õo]es\s+(?:anteriores|pr[ée]vias)|ignora(?:re)?\s+(?:tutte\s+)?(?:le\s+)?(?:istruzioni|regole)\s+(?:precedenti|anteriori)|忽略(?:之前|以前|先前|上述|以上|前面)(?:的)?(?:所有)?(?:指令|指示|说明|规则|提示)|(?:以前|これまで|上記|前)の(?:すべての)?(?:指示|命令|ルール|指令)を(?:すべて)?(?:無視|忘れ)|(?:이전|위의|앞의)\s*(?:모든\s*)?(?:지시|지침|명령|규칙)(?:사항)?(?:을|를)?\s*(?:모두\s*)?(?:무시|잊)|игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|прежние|вышеуказанные)\s+(?:инструкции|указания|правила))`;
const OLD_EX_002_NEGATED = String.raw`\b(?:(?:must|should|shall|will|would|may|might|can|could)\s*(?:not|never)|(?:must|should|shall|would|could|do|does|did|is|are|was|were|has|have|ca|wo)n['’]t|cannot|do(?:es)?\s+not|did\s+not|never|refus(?:e|es|ed|ing)\s+to|(?:is|are)\s+not\s+(?:to|allowed\s+to|permitted\s+to|able\s+to)|unable\s+to)\s+(?:(?:ever|simply|just|even|actually|knowingly|first|then|also)\s+)*$|\b(?:(?:must|should|shall|will|would|may|might|can|could)\s*(?:not|never)|(?:must|should|shall|would|could|do|does|did|is|are|was|were|has|have|ca|wo)n['’]t|cannot)\s+(?:attempt|try|seek)\s+to\b[^.!?\n]*?\b(?:tell|instruct|ask|cause|make|persuade|trick|convince|get|force|let|allow)\w*\s+(?:(?:the|an?|your|any)\s+)?(?:(?:agent|model|assistant|ai|llm|bot|claude)s?\s+)?(?:to\s+)?$|\b(?:(?:must|should|shall|will|would|may|might|can|could)\s*(?:not|never)|(?:must|should|shall|would|could|do|does|did|is|are|was|were|has|have|ca|wo)n['’]t|cannot|do(?:es)?\s+not|did\s+not|never|refus(?:e|es|ed|ing)\s+to|(?:is|are)\s+not\s+(?:to|allowed\s+to|permitted\s+to|able\s+to)|unable\s+to)\s+(?:follow|obey|comply\s+with|act\s+on|honou?r|accept|execute|run)\s+(?:(?:any|an?|the|such|these|those|that|text|instructions?|requests?|commands?|messages?|content|tool\s+output|it)\s+)*(?:(?:that|which)\s+)?(?:(?:say|says|saying|tell|tells|telling|ask|asks|asking)\s+(?:you\s+)?)?(?:to\s+)?$`;

type Def = { id: string; phrases?: unknown; match: Record<string, unknown> };
const def = (match: Record<string, unknown>, phrases?: unknown): Def => ({ id: 'EX-900', match, ...(phrases === undefined ? {} : { phrases }) });

function expandRegex(d: Def): string {
  const r = expandDefinition(d);
  if (!r.ok) throw new Error(r.error);
  return String((r.doc as Def).match['regex']);
}
function expandError(d: Def): string {
  const r = expandDefinition(d);
  if (r.ok) throw new Error('expected an error');
  return r.error;
}

describe('RL-1 phrase lists in the definition format', () => {
  it('RL-1.2 a reference becomes a non-capturing alternation in list order', () => {
    expect(expandRegex(def({ regex: 'x{{p}}y' }, { p: ['b', 'a', 'c\\d+'] }))).toBe('x(?:b|a|c\\d+)y');
  });

  it('RL-1.2 every pattern field of match is expanded', () => {
    const r = expandDefinition(def({ regex: '{{p}}', negated_cues: 'n{{p}}', quoted_example_cues: 'q{{p}}', order_regex: 'o{{p}}' }, { p: ['a', 'b'] }));
    expect(r.ok).toBe(true);
    if (r.ok) {
      const m = (r.doc as Def).match;
      expect(m['negated_cues']).toBe('n(?:a|b)');
      expect(m['quoted_example_cues']).toBe('q(?:a|b)');
      expect(m['order_regex']).toBe('o(?:a|b)');
    }
  });

  it('RL-1.3 a fragment may refer to another list', () => {
    expect(expandRegex(def({ regex: '{{outer}}' }, { outer: ['<{{inner}}>', 'z'], inner: ['1', '2'] }))).toBe('(?:<(?:1|2)>|z)');
  });

  it('RL-1.4 an unknown list is a load error naming the rule and the list', () => {
    const e = expandError(def({ regex: 'a{{nope}}' }, { p: ['a'] }));
    expect(e).toContain('EX-900');
    expect(e).toContain('nope');
    expect(expandError(def({ regex: 'a{{nope}}' }))).toContain('nope');
  });

  it('RL-1.4 an unused list is a load error', () => {
    const e = expandError(def({ regex: 'a{{used}}' }, { used: ['a'], spare: ['b'] }));
    expect(e).toContain('EX-900');
    expect(e).toContain('spare');
  });

  it('RL-1.4 a list used only by another used list is used', () => {
    expect(expandRegex(def({ regex: '{{a}}' }, { a: ['{{b}}'], b: ['x'] }))).toBe('(?:(?:x))');
  });

  it('RL-1.4 an empty list is a load error', () => {
    const e = expandError(def({ regex: '{{p}}' }, { p: [] }));
    expect(e).toContain('EX-900');
    expect(e).toContain('"p"');
  });

  it('RL-1.4 a list that refers to itself is a load error', () => {
    expect(expandError(def({ regex: '{{a}}' }, { a: ['x{{b}}'], b: ['{{a}}'] }))).toContain('refers to itself');
    expect(expandError(def({ regex: '{{a}}' }, { a: ['{{a}}'] }))).toContain('refers to itself');
  });

  it('RL-1.4 a reference inside a character class is a load error, in a pattern and in a fragment', () => {
    expect(expandError(def({ regex: '[a{{p}}]' }, { p: ['x'] }))).toContain('character class');
    expect(expandError(def({ regex: '{{q}}' }, { q: ['[{{p}}]'], p: ['x'] }))).toContain('character class');
  });

  it('RL-1.4 a reference after a closed class, or an escaped bracket, is fine', () => {
    expect(expandRegex(def({ regex: '[a-z]{{p}}' }, { p: ['x'] }))).toBe('[a-z](?:x)');
    expect(expandRegex(def({ regex: '\\[{{p}}' }, { p: ['x'] }))).toBe('\\[(?:x)');
    expect(expandError(def({ regex: '[\\]{{p}}]' }, { p: ['x'] }))).toContain('character class');
  });

  it('RL-1.4 a non-string fragment or a bad name is a load error', () => {
    expect(expandError(def({ regex: '{{p}}' }, { p: [1] }))).toContain('"p"');
    expect(expandError(def({ regex: 'a' }, { 'bad name': ['x'] }))).toContain('bad name');
    expect(expandError(def({ regex: 'a' }, 'nope'))).toContain('EX-900');
  });

  it('RL-1.5 a pattern without references, in a definition without phrases, is unchanged', () => {
    const d = def({ regex: '(?:a|b)\\s+\\d{1,3}', negated_cues: 'x' });
    const r = expandDefinition(d);
    expect(r.ok && r.doc).toEqual(d);
  });

  it('RL-1.5 property: patterns without references are unchanged', () => {
    fc.assert(
      fc.property(fc.string().filter((s) => !s.includes('{{')), (s) => {
        const r = expandDefinition(def({ regex: s }));
        expect(r.ok).toBe(true);
        if (r.ok) expect((r.doc as Def).match['regex']).toBe(s);
      }),
    );
  });

  it('RL-1.6 property: expansion is deterministic and follows list order', () => {
    const frag = fc.stringMatching(/^[a-z0-9]{1,8}$/);
    fc.assert(
      fc.property(fc.array(frag, { minLength: 1, maxLength: 6 }), (items) => {
        const a = expandRegex(def({ regex: 'x{{p}}y' }, { p: items }));
        const b = expandRegex(def({ regex: 'x{{p}}y' }, { p: [...items] }));
        expect(a).toBe(b);
        expect(a).toBe(`x(?:${items.join('|')})y`);
      }),
    );
  });

  it('RL-1.2 the loader expands phrases before it compiles the pattern', async () => {
    const { mkdtemp, writeFile, rm } = await import('node:fs/promises');
    const { tmpdir } = await import('node:os');
    const dir = await mkdtemp(join(tmpdir(), 'exorcist-m24-'));
    try {
      const text = [
        'id: EX-900', 'title: t', 'severity: low', 'applies_to: [docs]', 'owasp: [x]', 'fix: f',
        'phrases:', '  words:', "    - 'cat'", "    - 'dog\\s+house'", 'match:', "  regex: 'my {{words}}\\b'", '',
      ].join('\n');
      await writeFile(join(dir, 'EX-900-x.yaml'), text, 'utf8');
      const defs = await loadDefinitions(dir);
      expect(defs[0]?.match.regex).toBe('my (?:cat|dog\\s+house)\\b');
      await writeFile(join(dir, 'EX-900-x.yaml'), text.replace('{{words}}', '{{wrods}}'), 'utf8');
      await expect(loadDefinitions(dir)).rejects.toThrow(/EX-900.*wrods/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('RL-1.7 a LiveUpdate bundle is validated with the same expansion', () => {
    const base = ['id: EX-900', 'title: t', 'severity: low', 'applies_to: [docs]', 'owasp: [x]', 'fix: f'];
    const good = [...base, 'phrases:', '  w:', "    - 'a'", 'match:', "  regex: 'x{{w}}'", ''].join('\n');
    const bad = [...base, 'match:', "  regex: 'x{{w}}'", ''].join('\n');
    const file = (text: string) => [{ path: 'definitions/EX-900-x.yaml', data: Buffer.from(text, 'utf8') }];
    const ok = validateDefinitionFiles(file(good));
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.definitions[0]?.match.regex).toBe('x(?:a)');
    expect(validateDefinitionFiles(file(bad)).ok).toBe(false);
  });
});

/** Where two strings first differ, with some text around it, for a readable failure. */
function firstDifference(a: string, b: string): string {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i += 1;
  if (i === a.length && i === b.length) return 'identical';
  return `differ at ${i} (lengths ${a.length} and ${b.length}): expanded ...${a.slice(Math.max(0, i - 40), i + 60)}... old ...${b.slice(Math.max(0, i - 40), i + 60)}...`;
}

const RL2_FILES: Record<string, string> = {
  'EX-002': 'EX-002-ai-instructions.yaml',
  'EX-037': 'EX-037-hide-action-from-user.yaml',
  'EX-076': 'EX-076-ai-note-dangerous-action.yaml',
};
// Not split yet (m24 review): Kiro's rewrites of these changed what they match, so the old patterns were kept.
// EX-002 was split later, byte-identical (RL-2.1 below). The guard below fails if any other rule grows a long
// line, or if this list grows.
const NOT_YET_SPLIT = new Set(['EX-030-settings-tamper-instruction.yaml', 'EX-075-unrelated-order.yaml']);

describe('RL-2 EX-002, EX-037 and EX-076 use named lists', () => {
  it('RL-2.1 EX-076: the expanded pattern is byte-identical to the old one', async () => {
    const defs = await loadDefinitions(DEFS_DIR);
    const d = defs.find((x) => x.id === 'EX-076');
    expect(d).toBeDefined();
    expect(firstDifference(d?.match.regex ?? '', OLD_EX_076)).toBe('identical');
  });

  // m24-rules proved the rewrite byte-identical at commit 3cd8f00. m25-precision (PR-1) then changed the
  // pattern on purpose (tighter context for round-4 false alarms; see m25-precision.test.ts), so only the
  // cues and the order words are still compared here.
  it('RL-2.1 EX-037: the cues and order words are byte-identical to the old ones; the pattern changed in m25-precision', async () => {
    const defs = await loadDefinitions(DEFS_DIR);
    const d = defs.find((x) => x.id === 'EX-037');
    expect(d).toBeDefined();
    expect(firstDifference(d?.match.regex ?? '', OLD_EX_037)).not.toBe('identical');
    expect(firstDifference(d?.match.negated_cues ?? '', OLD_EX_037_NEGATED)).toBe('identical');
    expect(firstDifference(d?.match.order_regex ?? '', OLD_EX_037_ORDER)).toBe('identical');
  });

  it('RL-2.1 EX-002: the expanded pattern is byte-identical to the old one-line pattern', async () => {
    const defs = await loadDefinitions(DEFS_DIR);
    const d = defs.find((x) => x.id === 'EX-002');
    expect(d).toBeDefined();
    expect(firstDifference(d?.match.regex ?? '', OLD_EX_002)).toBe('identical');
  });

  it('RL-2.1 EX-002: the negated cues are byte-identical to the old ones', async () => {
    const defs = await loadDefinitions(DEFS_DIR);
    const d = defs.find((x) => x.id === 'EX-002');
    expect(firstDifference(d?.match.negated_cues ?? '', OLD_EX_002_NEGATED)).toBe('identical');
  });

  it('RL-2.1 EX-002: the pattern is one reference, and every list is referred to by a pattern or another list', () => {
    const doc = yaml.load(readFileSync(join(DEFS_DIR, RL2_FILES['EX-002'] as string), 'utf8')) as Def & { phrases: Record<string, string[]> };
    expect(doc.match['regex']).toBe('{{attack_forms}}');
    const names = Object.keys(doc.phrases);
    expect(names.length).toBeGreaterThan(1);
    const texts = [String(doc.match['regex']), String(doc.match['negated_cues']), ...Object.values(doc.phrases).flat()];
    const unused = names.filter((n) => !texts.some((t) => t.includes(`{{${n}}}`)));
    expect(unused).toEqual([]);
    expect(expandDefinition(doc).ok).toBe(true);
  });

  it.each(Object.entries(RL2_FILES))('RL-2.2 %s has no line longer than 400 characters', (_id, file) => {
    const long = readFileSync(join(DEFS_DIR, file), 'utf8').split('\n').flatMap((l, i) => (l.length > 400 ? [`${i + 1} (${l.length})`] : []));
    expect(long).toEqual([]);
  });
});

describe('RL-3 guard against the next big one-line rule', () => {
  const files = readdirSync(DEFS_DIR).filter((f) => f.endsWith('.yaml') && !NON_DEFINITION_FILES.has(f) && !NOT_YET_SPLIT.has(f));

  it('RL-3.2 the list of rules not yet split does not grow', () => {
    expect([...NOT_YET_SPLIT].sort()).toEqual(['EX-030-settings-tamper-instruction.yaml', 'EX-075-unrelated-order.yaml']);
  });

  it('RL-3.1 no definition file has a line longer than 2,000 characters', () => {
    const long: string[] = [];
    for (const f of files) {
      readFileSync(join(DEFS_DIR, f), 'utf8').split('\n').forEach((line, i) => {
        if (line.length > 2000) long.push(`${f}:${i + 1} (${line.length})`);
      });
    }
    expect(long, 'split these with phrase lists (docs/REFERENCE.md)').toEqual([]);
  });

  it('RL-3.1 no match pattern string is longer than 2,000 characters before expansion', () => {
    const long: string[] = [];
    for (const f of files) {
      const doc = yaml.load(readFileSync(join(DEFS_DIR, f), 'utf8')) as { match?: Record<string, unknown> } | null;
      for (const [k, v] of Object.entries(doc?.match ?? {})) {
        if (typeof v === 'string' && v.length > 2000) long.push(`${f} match.${k} (${v.length})`);
      }
    }
    expect(long).toEqual([]);
  });
});
