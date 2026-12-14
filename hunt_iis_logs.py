#!/usr/bin/env python3
"""Hunt IIS W3C and HTTP.sys HTTPERR logs for NemesIIS (CVE-2026-142748) request shapes.

HIGH   Azure WAF custom rule CVE2026142748, regexes verbatim: 8 Dec Azure:FrontDoor, Azure:AppGwV3[n] (CRS 3.2,
       DRS 2.x), Azure:AppGwModSec[n] (CRS 3.1); v5.0 Azure:FrontDoor-v5, Azure:FrontDoorClassic, Azure:AppGwV3-v5.
       Corelight Code_Injection_Path, sid 7709907/7709908 equivalents; ET Open sid 2072931/2072932; CERT-FR
       CERTFR-2026-ALE-020 log regex.
MEDIUM Corelight Suspicious_Path (noncanonical dot dir + Unicode quote), sid 7709904/7709905/7709906; ET Open
       sid 2072933/2072934; Azure:plus-as-space (an Azure rule matches only if '+' in a raw URI is read as a space).
LOW    single weak indicators: noncanonical dot dir, Unicode quote in path, WinSxS segment,
       VB keyword, backslash traversal, ET Open sid 2072935/2072936 cookieless token.
IIS2Bleed (CVE-2026-145705, MEDIUM, own rule prefix and "cves" value): ET Open sid 2072941 web.config short name.

Inputs: files, globs or directories (recursive); .gz/.bz2/.zip read transparently. Fields come from
each #Fields header, so mid-file restarts, custom field sets, central W3C (s-sitename) and HTTPERR layouts
all parse. HTTPERR matters: http.sys rejects encoded CR/LF/NUL and %u in the path with 400 before IIS logs
anything. With --json-field, lines starting with '{' are JSON (e.g. Front Door, Cloudflare exports) and the
named field is checked as a raw request URI. Records without a date are always scanned, even with --since.
Exit: 1 HIGH hit(s); else 3 if coverage is incomplete (missing path, unreadable file, no records,
over-long line truncated); else 0. 2 = usage.
Python 3.9+, stdlib only.
"""
import argparse, bz2, glob, gzip, json, os, re, sys, zipfile, zlib
from collections import Counter, defaultdict
from urllib.parse import unquote_to_bytes

# Verbatim from the Microsoft Azure WAF custom rules; non-ASCII written as \\uXXXX. AFD, APPGW_V3: 8 Dec, replaced
# in v5.0 (10 Dec) by AFD5, APPGW5 (AND-ed match conditions, each a list of OR-ed values). APPGW_MODSEC is unchanged.
AFD = [
    r'(["\x93\x94]|\u201c|\u201d|\uff02|%u(0022|201[cd]|ff02))\s*(,|\uff0c|%u(002|ff0)c)\s*(\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d)+((u|%u00[57]5)?([sil]|%u00([46][9c]|[57]3))|[%&]|%u002[56])?\s*(\)|\uff09|%u(002|ff0)9)\s*([\0\r\n\x85]|\u0085|\u2028|\u2029|%u(000[0ad]|0085|202[89]))',
]
APPGW_V3 = [
    r'(?i)%u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89])',
    r'(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
    r'(["\x93\x94]|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\v]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\v]*%u(000[0ad]|0085|202[89]))',
    r'["\x93\x94][\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|(u|%u00[57]5)?([ils]|%u00([46][9c]|[57]3))|%u002[56]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'%(?i:u(0022|201[cd]|ff02)[\s\v]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\v]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\v]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\v]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\v]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\v]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
]
APPGW_MODSEC = [
    r'(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3)[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:(u|%u00[57]5)?%u00([46][9c]|[57]3))[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(?i:([\x22\x93]|%u(0022|ff02|201[cd]))[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'(\x94|\xef\xbc\x82|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils])?[\s\x0b]*(\)|(?-i:\xef)\xbc\x89|%u(002|ff0)9)[\s\x0b]*%u(000[0ad]|0085|202[89]))',
    r'%(?i:u(0022|201[cd]|ff02)[\s\x0b]*(,|(?-i:\xef)\xbc\x8c|%u(002|ff0)c)[\s\x0b]*(\d|(?-i:\xef)\xbc[\x90-\x99]|%u(003|ff1)\d)+([%&]|%u002[56]|(u|%u00[57]5)?[ils])?)[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'(\x93|\xe2\x80[\x9c\x9d])[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
    r'([\x22\x94]|\xef\xbc\x82)[\s\x0b]*(,|\xef\xbc\x8c|%(?i:u(002|ff0)c))[\s\x0b]*(\d|\xef\xbc[\x90-\x99]|%(?i:u(003|ff1))\d)+(?i:([%&]|%u002[56]|(u|%u00[57]5)?[ils]))?[\s\x0b]*(\)|\xef\xbc\x89|%(?i:u(002|ff0))9)[\s\x0b]*([\0\n\r]|\xc2?\x85|\xe2\x80[\xa8\xa9])',
]

AFD_CLASSIC = r'(["\x93\x94]|\u201c|\u201d|\uff02|%u(0022|201[cd]|ff02))\s*(,|\uff0c|%u(002|ff0)c)\s*(\d|\xef\xbc[\x90-\x99]|%u(003|ff1)\d)+(u|%u00[57]5)?([sil%&]|%u00([46][9c]|[57]3|2[56]))?\s*(\)|\xef\xbc\x89|%u(002|ff0)9)\s*([\0\r\n]|\xc2?\x85|\xe2\x80[\xa8\xa9]|%u(000[0ad]|0085|202[89]))'
AFD5 = [
    r'(["\x93\x94]|\u201c|\u201d|\uff02|%u(0022|201[cd]|ff02))(\s|\u0085|\u00a0|\u1680|\xe2\x80[\x80-\x8b]|\u2028|\u2029|\u202f|\u205f|\u3000|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)| _(\u2028|%u2028))*(,|\uff0c|%u(002|ff0)c)',
    r'(,|\uff0c|%u(002|ff0)c)(\s|\u0085|\u00a0|\u1680|\xe2\x80[\x80-\x8b]|\u2028|\u2029|\u202f|\u205f|\u3000|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*((\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d)+|(&|\uff06)(h|\uff28|\uff48)(\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d|[a-f]|\uff21|\uff22|\uff23|\uff24|\uff25|\uff26|\uff41|\uff42|\uff43|\uff44|\uff45|\uff46)+)u?[sil]?($|\W)',
    r'\W(\w{5})?(\d|\uff10|\uff11|\uff12|\uff13|\uff14|\uff15|\uff16|\uff17|\uff18|\uff19|%u(003|ff1)\d|[a-h]|\uff21|\uff22|\uff23|\uff24|\uff25|\uff26|\uff41|\uff42|\uff43|\uff44|\uff45|\uff46|u?([sil]|\uff2c|\uff4c|%uff[24]c|%u00([46][9c]|[57]3))|[%&]|%u002[56])+(\s|\u0085|\u00a0|\u1680|\xe2\x80[\x80-\x8b]|\u2028|\u2029|\u202f|\u205f|\u3000|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*(\)|\uff09|%u(002|ff0)9)',
    r"(\)|\uff09|%u(002|ff0)9)(\s|\u0085|\u00a0|\u1680|\xe2\x80[\x80-\x8b]|\u2028|\u2029|\u202f|\u205f|\u3000|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*(\x85|((\uff1a)?('|\u2018|\u2019|\uff07|rem |\uff32\uff45\uff4d |\uff52\uff45\uff4d ).*)?([\0\r\n]|\u0085|\u2028|\u2029|%u(000[0ad]|0085|202[89])))",
]
APPGW5 = [
    [r'(["\x{201c}\x{201d}\x{ff02}]|\x{e2}\x{80}\x{9c}|(?i:%u(0022|201[cd]|ff02)))',
     r'(^|[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})([\x93\x94\xd3]|\x81h|\xa1[\xa8\xb1])($|[^\x80-\xbf])'],
    [r'(?i)(["\x{201c}\x{201d}\x{ff02}]|(?-i:\342\200\234)|%u(0022|201[cd]|ff02))(([\s\v\pZ\205\x{200b}]|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))((_|%u005f)([\n\r\p{Zl}\p{Zp}]|(?-i:\342\200\250)|%u(000[ad]|202[89])))?)*([,\x{ff0c}]|%u(002|ff0)c)',
     r'([\x93\x94\xd3]|\x81h|\xa1[\xa8\xb1])(([\s\v]|\xc2[\x85\xa0]|\xe1\x9a\x80|\xe2(\x80[\x80-\x8b\xa8\xa9\xaf]|\x81\x9f)|\xe3\x80\x80)|(?i:%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*((,|\xef\xbc\x8c)|(?i:%u(002c|ff0c)))'],
    [r'(?i)([,\x{ff0c}]|(%u(002c|ff0c)))([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([\d\x{ff10}-\x{ff19}]|(%u(003|ff1)\d))+',
     r'(?i)([,\x{ff0c}]|(%u(002c|ff0c)))([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([&\x{ff06}]|(%u(0026|ff06)))([h\x{ff28}])([\da-f\x{ff10}-\x{ff19}\x{ff21}-\x{ff26}]|%u(003\d|00[46][1-6]|ff(1\d|[24][1-6])))+',
     r'(?i)([,\x{ff0c}]|(%u(002c|ff0c)))([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([&\x{ff06}]|(%u(0026|ff06)))(%u(00[46]8|ff[24]8))([\da-f\x{ff10}-\x{ff19}\x{ff21}-\x{ff26}]|%u(003\d|00[46][1-6]|ff(1\d|[24][1-6])))+'],
    [r'(?i)([,\x{ff0c}]|(%u(002c|ff0c))|[\s\v\pZ\x{85}\x{200b}])([\d\x{ff10}-\x{ff19}]|(%u(003|ff1)\d))+([Uu]?([ILil]|(?-i:[Ss]))|[%&])?([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([)\x{ff09}]|(%u(0029|ff09)))',
     r'(?i)(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))([\d\x{ff10}-\x{ff19}]|(%u(003|ff1)\d))+([Uu]?([ILil]|(?-i:[Ss]))|[%&])?([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([)\x{ff09}]|(%u(0029|ff09)))',
     r'(?i)([h\x{ff28}])([\da-f\x{ff10}-\x{ff19}\x{ff21}-\x{ff26}]|%u(003\d|00[46][1-6]|ff(1\d|[24][1-6])))+([Uu]?([ILil]|(?-i:[Ss]))|[%&])?([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([)\x{ff09}]|(%u(0029|ff09)))',
     r'(?i)(%u(00[46]8|ff[24]8))([\da-f\x{ff10}-\x{ff19}\x{ff21}-\x{ff26}]|%u(003\d|00[46][1-6]|ff(1\d|[24][1-6])))+([Uu]?([ILil]|(?-i:[Ss]))|[%&])?([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([)\x{ff09}]|(%u(0029|ff09)))'],
    [r'(?i)([)\x{ff09}]|%u(0029|ff09))([\s\v\pZ\205\x{200b}]|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*([\000\n\r\205\p{Zl}\p{Zp}]|(?-i:\342\200\250)|%u(00(0[0ad]|85)|202[89]))',
     r"(?i)([)\x{ff09}]|%u(0029|ff09))([\s\v\pZ\205\x{200b}]|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*([:\x{ff1a}]|%u(003a|ff1a))?(['\x{2018}\x{2019}\x{ff07}]|%u(0027|201[89]|ff07)).*([\000\n\r\205\p{Zl}\p{Zp}]|(?-i:\342\200\250))",
     r'(?i)([)\x{ff09}]|%u(0029|ff09))([\s\v\pZ\205\x{200b}]|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*([:\x{ff1a}]|%u(003a|ff1a))?rem[\s\v\pZ\205\x{200b}].*([\000\n\r\205\p{Zl}\p{Zp}]|(?-i:\342\200\250)|%u(00(0[0ad]|85)|202[89]))',
     r'(?i)([)\x{ff09}]|%u(0029|ff09))([\s\v\pZ\205\x{200b}]|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))*([:\x{ff1a}]|%u(003a|ff1a))?rem%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000).*([\000\n\r\205\p{Zl}\p{Zp}]|(?-i:\342\200\250))',
     r"(?i)([)\x{ff09}]|(%u(0029|ff09)))([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([:\x{ff1a}]|(%u(003a|ff1a)))?(['\x{2018}\x{2019}\x{ff07}]|(%u(0027|201[89]|ff07))).*(%u(00(0[0ad]|85)|202[89]))",
     r'(?i)([)\x{ff09}]|(%u(0029|ff09)))([\s\v\pZ\x{85}\x{200b}]|(%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*([:\x{ff1a}]|(%u(003a|ff1a)))?[rR][eE][mM](%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)).*(%u(00(0[0ad]|85)|202[89]))',
     r'((\)|\xef\xbc\x89)|(?i:%u(0029|ff09)))(([\s\v]|\xc2[\x85\xa0]|\xe1\x9a\x80|\xe2(\x80[\x80-\x8b\xa8\xa9\xaf]|\x81\x9f)|\xe3\x80\x80)|(?i:%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000)))*\x85'],
]


class Then:
    """a.*b with '.' not matching LF, linear: b is searched once per line, after the first a ending on it."""

    def __init__(self, a, b):
        self.a, self.b = a, b

    def search(self, u):
        last, lf = None, b"\n" if isinstance(u, bytes) else "\n"
        for m in self.a.finditer(u):
            nl = u.find(lf, m.end())
            if nl != last:
                last = nl
                if self.b.search(u, m.end(), len(u) if nl < 0 else nl + 1):
                    return True
        return False


class Reversed:
    def __init__(self, rx):
        self.rx = rx

    def search(self, u):
        return self.rx.search(u[::-1])


def appgw5(p):
    """Python bytes form of an AppGw v5 value, read as RE2 in Latin-1 mode (the values mix byte and code point escapes;
    this reading fits their own UTF-8 spellings): code points above U+00FF never match, \\pZ is space or NBSP.
    A top-level '.*' becomes Then."""
    p = re.sub(r"\\x\{[0-9a-f]{3,}\}(-\\x\{[0-9a-f]{3,}\})?", "", p)
    p = re.sub(r"\\x\{([0-9a-f]{2})\}", r"\\x\1", p).replace(r"\pZ", r"\x20\xa0")
    p = p.replace(r"\p{Zl}", "").replace(r"\p{Zp}", "")
    a, dot, b = p.partition(".*")
    return Then(re.compile(a.encode()), re.compile(("(?i)" * a.startswith("(?i)") + b).encode())) if dot \
        else re.compile(p.encode())


# AFD5 rewritten for a backtracking engine (tests prove equivalence): [2] matched right to left, the '.*' of [3] as Then.
_WS5 = r'(\s|\u0085|\u00a0|\u1680|\xe2\x80[\x80-\x8b]|\u2028|\u2029|\u202f|\u205f|\u3000|%u(00(0[9a-d]|20|85|a0)|1680|20(0[\dab]|2[89f]|5f)|3000))'
_CL5, _LB5 = r'(\)|\uff09|%u(002|ff0)9)', r'([\0\r\n]|\u0085|\u2028|\u2029|%u(000[0ad]|0085|202[89]))'
_AFD5_2R = r'(\)|\uff09|9(200|0ff)u%)(\s|\u0085|\u00a0|\u1680|[\x80-\x8b]\x80\xe2|\u2028|\u2029|\u202f|\u205f|\u3000|(([9a-d]0|02|58|0a)00|0861|([\dab]0|[89f]2|f5)02|0003)u%)*(\d|[\uff10-\uff19]|\d(300|1ff)u%|[a-h\uff21-\uff26\uff41-\uff46]|([sil]|\uff2c|\uff4c|c[24]ffu%|([9c][46]|3[57])00u%)u?|[%&]|[56]200u%)+(\w{5})?\W'
RX_AFD5 = [[re.compile(AFD5[0], re.ASCII)], [re.compile(AFD5[1], re.ASCII)], [Reversed(re.compile(_AFD5_2R, re.ASCII))],
           [re.compile(_CL5 + _WS5 + r'*(\x85|' + _LB5 + ')', re.ASCII),
            Then(re.compile(_CL5 + _WS5 + r"*(\uff1a)?('|\u2018|\u2019|\uff07|rem |\uff32\uff45\uff4d |\uff52\uff45\uff4d )", re.ASCII),
                 re.compile(_LB5, re.ASCII))]]
RX_AFD = [("FrontDoor", re.compile(AFD[0], re.ASCII)), ("FrontDoorClassic", re.compile(AFD_CLASSIC, re.ASCII))]
RX_APPGW5 = [[appgw5(p) for p in c] for c in APPGW5]
RX_APPGW = [(f"AppGwV3[{i}]", re.compile(p.encode())) for i, p in enumerate(APPGW_V3)] + \
           [(f"AppGwModSec[{i}]", re.compile(p.encode())) for i, p in enumerate(APPGW_MODSEC)]
QUOTEISH = re.compile(rb'["\x93\x94\xd3]|\x81h|\xa1[\xa8\xb1]|\xef\xbc\x82|\xe2\x80[\x9c\x9d]|%u', re.I)

PCT = re.compile(rb"%([uU][0-9a-fA-F]{4}|[0-9a-fA-F]{2})")
NONCANON = re.compile(rb"[/\\](?:\.\.\x20+|\.{3,}\x20*)[/\\]")
UQUOTE = re.compile(rb"\xe2\x80[\x9c\x9d]|\xef\xbc\x82")
GENPUNCT = re.compile(rb"\xe2\x80[\x80-\xbf]")
VB = re.compile(rb"shared[ \t]+sub[ \t]+new|#end[ \t]+externalsource", re.I)
VB_SHARED = re.compile(rb"shared\s+sub\b", re.I)  # with VB_END: linear form of shared\s+sub\b.*\bend\s+sub
VB_END = re.compile(rb"\bend\s+sub", re.I)
WINSXS = re.compile(rb"[/\\]winsxs(?:[/\\]|$)", re.I)
BSLASH = re.compile(rb"\.\.\?\\\.\.|^\\\.\.")
CF_QUOTE, CF_LS = re.compile(rb"\xe2\x80[\x9c\x9d]|\xef\xbc\x82"), re.compile(rb"\xe2\x80[\xa8\xa9]")
COOKIELESS = (b"/(X(", b"/(S(")
ET_TOKEN = re.compile(rb"/\([XS]\([a-zA-Z]+\)\)/")
ET_TRAVERSAL = re.compile(rb"(?<!\.)(?<!\xc0\xae)(?:(?:\.|\xc0\xae)+(?:[/\\]|\xc0\xaf)+){2,}")
ET_GENPUNCT = re.compile(rb"\xe2\x80|%u20[0-9a-f]{2}", re.I)
SHORTNAME = re.compile(rb"/web~1\.(?:\*|con)", re.I)
CVES = {"IIS2Bleed": "CVE-2026-145705"}
AUTHORITY = re.compile(rb"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/?]*")
PREFILTER = re.compile(rb'[%"\\~\x80-\xff]|\.\.|/\(|(?i:shared|#end|winsxs)')  # every rule needs one of these
CTRL = re.compile(r"[\x00-\x1f\x7f]")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

ALIASES = {"uri-stem": "cs-uri-stem", "uri-querystring": "cs-uri-query", "clientip": "c-ip",
           "date-utc": "date", "time-utc": "time", "status": "sc-status", "method": "cs-method",
           "serverport": "s-port", "x-forwarded-for": "cs(x-forwarded-for)"}
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
LOGNAME = re.compile(r"\.(log|txt|json|jsonl|ndjson)(\.\d+)?(\.(gz|bz2))?$|\.(gz|bz2|zip)$", re.I)


def pct_decode(b, passes=1, pct_u=False):
    for _ in range(passes):
        n = PCT.sub(lambda m: chr(int(m.group(1)[1:], 16)).encode("utf-8", "surrogatepass")
                    if len(m.group(1)) == 5 else bytes([int(m.group(1), 16)]), b) if pct_u else unquote_to_bytes(b)
        if n == b:
            break
        b = n
    return b


def variants(field):
    """Byte forms of a logged stem; IIS writes raw non-ASCII request bytes and U+0085 as cp1252 mojibake."""
    try:
        text = field.decode("utf-8")
    except UnicodeDecodeError:  # ANSI log (logInUTF8=false)
        return [field.decode("cp1252", "replace").encode("utf-8"), field]
    try:
        r = text.encode("cp1252")
        r.decode("utf-8")
    except UnicodeError:
        return [field]
    return [field, r] if r != field else [field]


def views(rec):
    """Azure-equivalent (double URL-decoded) path views, full-URI views and decoded query."""
    if rec["kind"] == "w3c":
        # IIS already decoded the stem once and writes spaces (and %2B) as '+'
        paths = [pct_decode(v.replace(b"+", b" ")) for v in variants(rec["stem"])]
        q = b"" if rec["query"] == b"-" else pct_decode(rec["query"].replace(b"+", b" "), 2)
    else:
        path, sep, query = AUTHORITY.sub(b"", rec["uri"]).partition(b"?")
        paths = [pct_decode(path, 2)]  # raw wire form: '+' in a path is a literal plus
        q = pct_decode(query.replace(b"+", b" "), 2) if sep else b""
    return paths, [p + b"?" + q if q else p for p in paths], q


def azure(u):
    """Azure rule labels matching one decoded URI view."""
    hits = {"Azure:" + n for n, rx in RX_APPGW if rx.search(u)}
    if all(any(rx.search(u) for rx in c) for c in RX_APPGW5):
        hits.add("Azure:AppGwV3-v5")
    texts = {u.decode("utf-8", "replace").lower(), u.decode("latin-1").lower()}
    hits.update("Azure:" + n for n, rx in RX_AFD if any(rx.search(t) for t in texts))
    if any(all(any(rx.search(t) for rx in c) for c in RX_AFD5) for t in texts):
        hits.add("Azure:FrontDoor-v5")
    return hits


def detect(rec):
    if not PREFILTER.search(rec["stem"] + rec["query"] if rec["kind"] == "w3c" else rec["uri"]):
        return set(), []
    paths, uris, query = views(rec)
    hits = set()
    for u in uris:
        if QUOTEISH.search(u):
            hits.update(("HIGH", n) for n in azure(u))
        m = CF_QUOTE.search(u)
        if m and CF_LS.search(u, m.end()):
            hits.add(("HIGH", "CERTFR:ALE-020"))
        m = VB_SHARED.search(u)
        if m and VB_END.search(u, m.end()):
            hits.add(("HIGH", "Corelight:sid7709907-vb-shared-sub"))
        elif VB.search(u):
            hits.add(("LOW", "vb-keyword"))
    # Azure's UrlDecode maps '+' to space; in a raw path '+' is literal, so only a probe, not a breakout
    if rec["kind"] != "w3c" and not any(h[0] == "HIGH" for h in hits) and b"+" in rec["uri"]:
        if azure(pct_decode(rec["uri"].replace(b"+", b" "), 2)):
            hits.add(("MEDIUM", "Azure:plus-as-space"))
    for p, u in zip(paths, uris):
        zp = pct_decode(p, 4, pct_u=True)  # Corelight Zeek view: up to 4 passes, %uXXXX -> UTF-8
        nc, uq = NONCANON.search(zp), UQUOTE.search(zp)
        if nc and uq:
            hits.add(("MEDIUM", "Corelight:Suspicious_Path"))
            if b"\xe2\x80\xa8" in zp and VB.search(zp):
                hits.add(("HIGH", "Corelight:Code_Injection_Path"))
        elif nc:
            hits.add(("LOW", "noncanonical-dot-dir"))
        elif uq:
            hits.add(("LOW", "unicode-quote-in-path"))
        if nc and GENPUNCT.search(zp):
            hits.add(("MEDIUM", "Corelight:sid7709904-genpunct+dotdir"))
        if b"\xef\xbc\x82" in zp and b"/.." in zp:
            hits.add(("MEDIUM", "Corelight:sid7709906-fullwidth-quote+dotdot"))
        if WINSXS.search(zp):
            hits.add(("LOW", "winsxs-segment"))
            if b"/(" in zp and GENPUNCT.search(zp) and b"/..." in zp and b"\\.." in zp:
                hits.add(("HIGH", "Corelight:sid7709908-full-chain"))
        if zp.startswith(COOKIELESS):
            zu = pct_decode(u, 4, pct_u=True)  # ET matches the raw URI including the query
            if ET_TRAVERSAL.search(zu):
                hits.add(("HIGH", "ET:sid2072931-cookieless-genpunct-traversal") if ET_GENPUNCT.search(u)
                         else ("MEDIUM", "ET:sid2072933-cookieless-traversal"))
            if ET_TOKEN.match(zp):
                hits.add(("LOW", "ET:sid2072935-cookieless-token"))
        if SHORTNAME.search(zp):
            hits.add(("MEDIUM", "IIS2Bleed:sid2072941-web-config-shortname"))
    # IIS canonicalises '/(x)/a/..?\..' to stem '/(x)/' + query '\..', so test the query start too
    if BSLASH.search(rec.get("uri", b"")) or BSLASH.search(query):
        cookieless = b"/(" in (paths[0] if paths else b"")
        hits.add(("MEDIUM", "Corelight:sid7709905-cookieless-bslash") if cookieless else ("LOW", "bslash-dotdot"))
    return hits, uris


def sources(path):
    """Yield (display name, binary file object) for a plain, gzip, bz2 or zip log."""
    low = path.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith("/"):
                    with z.open(n) as fh:
                        yield f"{path}!{n}", fh
        return
    opener = gzip.open if low.endswith(".gz") else bz2.open if low.endswith(".bz2") else open
    with opener(path, "rb") as fh:
        yield path, fh


def capped(fh, cap, stats):
    """Yield (line, truncated); an over-long line keeps its first cap bytes and the rest is skipped unread."""
    while True:
        line = fh.readline(cap + 2)
        if not line:
            return
        cut = len(line) == cap + 2 and line[-1:] != b"\n"
        if cut:
            stats["truncated"] += 1
            while True:
                rest = fh.readline(1 << 20)
                if not rest or rest[-1:] == b"\n":
                    break
        yield line[:cap] if cut else line, cut


def dig(obj, path):
    for k in path.split("."):
        obj = obj.get(k) if isinstance(obj, dict) else None
    return obj


def records(name, fh, stats, cap, since=None, jfield=None, jclient=None):
    fields = None
    for n, (line, cut) in enumerate(capped(fh, cap, stats), 1):
        line = line.rstrip(b"\r\n")
        if n == 1 and line.startswith(b"\xef\xbb\xbf"):
            line = line[3:]
        if not line:
            continue
        if line.startswith(b"#"):
            if line.startswith(b"#Fields:"):
                fields = [ALIASES.get(f, f) for f in line[8:].decode("ascii", "replace").lower().split()]
            continue
        stats["lines"] += 1
        rec = {"file": name, "line": n, "raw": line, "row": {}, "truncated": cut}
        if jfield and line[:1] == b"{":
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            uri = dig(obj, jfield)
            if isinstance(uri, str):
                c = dig(obj, jclient) if jclient else None
                rec["row"] = {"c-ip": str(c).encode("utf-8", "surrogatepass")} if c is not None else {}
                rec.update(kind="json", uri=uri.encode("utf-8", "surrogatepass"))
                yield rec
                continue
            stats["unparsed"] += 1
            rec.update(kind="raw", uri=line)
            yield rec
            continue
        vals = line.split(b" ")  # IIS never writes a raw space inside a field; split on exactly one
        if fields and (len(vals) == len(fields) or cut and len(vals) < len(fields)):
            row = dict(zip(fields, vals)) if b'"' not in line else \
                {k: v[1:-1] if len(v) > 1 and v[:1] == v[-1:] == b'"' else v for k, v in zip(fields, vals)}
        else:
            stats["unparsed"] += 1
            row = {}
        if since and DATE.match(d := row.get("date", b"").decode("latin-1")) and d < since:
            stats["skipped_since"] += 1
            continue
        rec["row"] = row
        if "cs-uri-stem" in row:
            rec.update(kind="w3c", stem=row["cs-uri-stem"], query=row.get("cs-uri-query", b"-"))
        elif "cs-uri" in row:
            if row["cs-uri"] == b"-":
                continue
            rec.update(kind="httperr", uri=row["cs-uri"])
        else:
            rec.update(kind="raw", uri=line)  # unknown layout: scan the whole line
        yield rec


def s(b):
    return b.decode("utf-8", "backslashreplace") if isinstance(b, bytes) else b


def esc(t):
    """ASCII-only text for the terminal: no ANSI/C1 escapes, bidi overrides or console encoding errors."""
    return CTRL.sub(lambda m: f"\\x{ord(m.group()):02x}", str(t).encode("ascii", "backslashreplace").decode())


def finding(rec, hits, uris):
    r = rec["row"]
    g = lambda k: s(r[k]) if k in r and r[k] != b"-" else None
    sev = max((h[0] for h in hits), key=RANK.get)
    logged = (rec["stem"] + (b"?" + rec["query"] if rec["query"] != b"-" else b"")) if rec["kind"] == "w3c" else rec["uri"]
    return {"severity": sev, "rules": sorted(h[1] for h in hits), "source": rec["kind"],
            "cves": sorted({CVES.get(h[1].split(":")[0], "CVE-2026-142748") for h in hits}),
            "reached_iis": {"w3c": True, "httperr": False}.get(rec["kind"]),
            "ts": f"{g('date')}T{g('time')}Z" if g("date") else None, "client": g("c-ip"),
            "x_forwarded_for": g("cs(x-forwarded-for)"), "site": g("s-sitename"), "host": g("cs-host"),
            "s_port": g("s-port"), "method": g("cs-method"),
            "status": g("sc-status"), "substatus": g("sc-substatus"), "reason": g("s-reason"),
            "uri_logged": s(logged), "uri_decoded": s(uris[0]) if uris else None,
            "file": rec["file"], "line": rec["line"], "truncated": rec["truncated"], "raw_line": s(rec["raw"])}


def expand(args, warn, stats):
    for a in args:
        found = [a] if os.path.exists(a) else sorted(glob.glob(a, recursive=True))
        if not found:
            warn(f"no such path: {a}")
            stats["errors"] += 1
        for m in found:
            if os.path.isdir(m):
                for root, dirs, files in os.walk(m):
                    dirs.sort()
                    yield from (os.path.join(root, f) for f in sorted(files) if LOGNAME.search(f))
            else:
                yield m


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help=r"files, globs or dirs, e.g. C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR")
    ap.add_argument("-o", "--output", help="JSONL findings file (default stdout)")
    ap.add_argument("--summary", help="also write the per-client summary as JSON to this file")
    ap.add_argument("--min-severity", choices=list(RANK), default="LOW")
    ap.add_argument("--since", metavar="YYYY-MM-DD", help="skip records dated before this day (log date, UTC)")
    ap.add_argument("--max-line", type=int, default=65536, metavar="BYTES",
                    help="scan only the first BYTES of longer lines and exit 3 (default %(default)s)")
    ap.add_argument("--json-field", metavar="KEY[.KEY]", help="request URI field of JSON lines, e.g. properties.requestUri")
    ap.add_argument("--json-client", metavar="KEY[.KEY]", help="client IP field of JSON lines")
    a = ap.parse_args()
    if a.since and not DATE.match(a.since):
        ap.error("--since must be YYYY-MM-DD")
    if a.max_line < 1024:
        ap.error("--max-line must be at least 1024")
    warn = lambda m: print(esc(f"warning: {m}"), file=sys.stderr)
    stats = Counter()
    by_ip = defaultdict(lambda: {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "first": None, "last": None,
                                 "rules": Counter(), "status": Counter()})
    out = open(a.output, "w", encoding="utf-8") if a.output else sys.stdout
    with out:
        for path in expand(a.paths, warn, stats):
            try:
                for name, fh in sources(path):
                    stats["files"] += 1
                    for rec in records(name, fh, stats, a.max_line, a.since, a.json_field, a.json_client):
                        hits, uris = detect(rec)
                        if not hits or RANK[max((h[0] for h in hits), key=RANK.get)] < RANK[a.min_severity]:
                            continue
                        f = finding(rec, hits, uris)
                        out.write(json.dumps(f, ensure_ascii=True) + "\n")
                        ip = by_ip[f["client"] or "?"]
                        ip[f["severity"]] += 1
                        ip["rules"].update(f["rules"])
                        ip["status"][f["status"] or f["reason"] or "-"] += 1
                        if f["ts"]:
                            ip["first"] = min(filter(None, (ip["first"], f["ts"])))
                            ip["last"] = max(filter(None, (ip["last"], f["ts"])))
                        stats[f["severity"]] += 1
            except (OSError, EOFError, zipfile.BadZipFile, zlib.error) as e:
                stats["errors"] += 1
                warn(f"{path}: {e}")
    summary = {"stats": dict(stats), "clients": {k: {**v, "rules": dict(v["rules"]), "status": dict(v["status"])}
                                                 for k, v in sorted(by_ip.items(), key=lambda kv: (-kv[1]["HIGH"], -kv[1]["MEDIUM"], kv[0]))}}
    if a.summary:
        with open(a.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=1)
    e = sys.stderr
    print(f"# files={stats['files']} records={stats['lines']} unparsed={stats['unparsed']} errors={stats['errors']} "
          f"truncated={stats['truncated']} skipped_since={stats['skipped_since']} "
          f"HIGH={stats['HIGH']} MEDIUM={stats['MEDIUM']} LOW={stats['LOW']}", file=e)
    for ip, v in summary["clients"].items():
        print(esc(f"#  {ip:<40} H={v['HIGH']} M={v['MEDIUM']} L={v['LOW']} {v['first']} .. {v['last']} "
                  f"status={v['status']} rules={sorted(v['rules'])}"), file=e)
    if not stats["lines"]:
        warn("no log records read; check paths and permissions")
    if stats["truncated"]:
        warn(f"{stats['truncated']} line(s) longer than --max-line {a.max_line} were scanned only in part")
    return 1 if stats["HIGH"] else 3 if stats["errors"] or stats["truncated"] or not stats["lines"] else 0


if __name__ == "__main__":
    sys.exit(main())
