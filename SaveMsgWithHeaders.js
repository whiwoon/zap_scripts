// ZAP Targeted Script (Graal.js): Save message headers/body to Desktop\yymmdd_domain\safe_filename.ext
// - Request/Response headers + Request body are commented with COMMENT_PREFIX
// - Response body is appended raw (no comment), preserving original bytes
// - Saves only for html/js/json/xml/text (AJAX-like). Skips images/compressed/binary types.

var File = Java.type('java.io.File');
var Paths = Java.type('java.nio.file.Paths');
var Files = Java.type('java.nio.file.Files');
var StandardOpenOption = Java.type('java.nio.file.StandardOpenOption');
var StandardCharsets = Java.type('java.nio.charset.StandardCharsets');
var LocalDate = Java.type('java.time.LocalDate');
var DateTimeFormatter = Java.type('java.time.format.DateTimeFormatter');
var URLDecoder = Java.type('java.net.URLDecoder');

var MAX_FILENAME_LEN = 120;
var MAX_PARAM_PAIRS = 6;

function invokeWith(msg) {
    try {
        var uri = msg.getRequestHeader().getURI();
        var host = safeStringForFilename(safeString(uri.getHost()), 50);
        if (!host || host.length === 0) host = 'unknown_host';

        var yymmdd = LocalDate.now().format(DateTimeFormatter.ofPattern('yyMMdd'));
        var desktopDir = new File(java.lang.System.getProperty('user.home'), 'Desktop');
        var outDir = new File(desktopDir, yymmdd + '_' + host);
        if (!outDir.exists()) {
            outDir.mkdirs();
        }

        var decision = decideSaveAndExt(msg, uri);
        if (!decision.shouldSave) {
            print('Skip saving: ' + decision.reason);
            return;
        }
        var ext = decision.ext;

        var fileBase = buildFileBaseFromUrlAndBody(uri, msg);
        if (!fileBase || fileBase.length === 0) fileBase = 'request';
        fileBase = safeStringForFilename(fileBase, MAX_FILENAME_LEN);

        var targetFile = uniqueFile(outDir, fileBase + '.' + ext);

        var delims = getCommentDelimiters(ext);
        var headerBlocks = [];
        headerBlocks.push(commentBlock('URL', uri.toString(), delims));
        headerBlocks.push(commentBlock('Request Header', msg.getRequestHeader().toString(), delims));
        headerBlocks.push(commentBlock('Request Body', msg.getRequestBody() ? msg.getRequestBody().toString() : '', delims));
        headerBlocks.push(commentBlock('Response Header', msg.getResponseHeader() ? msg.getResponseHeader().toString() : '', delims));

        var sectionSpacer = '\r\n\r\n\r\n';
        var prefixText = headerBlocks.join(sectionSpacer) + sectionSpacer;
        var prefixBytes = prefixText.getBytes(StandardCharsets.UTF_8);

        var responseBody = msg.getResponseBody();
        var bodyBytes = responseBody ? responseBody.getBytes() : Java.to([], 'byte[]');

        var outPath = targetFile.toPath();
        var os = Files.newOutputStream(outPath, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        try {
            os.write(prefixBytes);
            if (bodyBytes && bodyBytes.length > 0) {
                os.write(bodyBytes);
            }
        } finally {
            os.close();
        }

        print('Saved to: ' + targetFile.getAbsolutePath());
    } catch (e) {
        print('Error in invokeWith: ' + e);
        throw e;
    }
}

function commentBlock(title, text, delims) {
    var content = (text && text.length > 0) ? text : '(empty)';
    var safeHeader = sanitizeForComment('--- ' + title + ' ---', delims);
    var safeContent = sanitizeForComment(content, delims);
    return delims.start + '\r\n' + safeHeader + '\r\n' + safeContent + '\r\n' + delims.end;
}

function getCommentDelimiters(ext) {
    var lower = (ext || '').toLowerCase();
    if (lower === 'html' || lower === 'xml') {
        return { start: '<!--', end: '-->' };
    }
    // default for js/json/txt and others
    return { start: '/*', end: '*/' };
}

function sanitizeForComment(text, delims) {
    var t = String(text);
    if (!delims || !delims.end) return t;
    // Prevent prematurely closing the comment block
    if (delims.end === '*/') {
        t = t.replace(/\*\//g, '* /');
    } else if (delims.end === '-->') {
        // HTML/XML comments cannot contain '--' sequences reliably
        t = t.replace(/-->/g, '-- >').replace(/--/g, '- -');
    }
    return t;
}

function decideSaveAndExt(msg, uri) {
    var respHeader = msg.getResponseHeader ? msg.getResponseHeader() : null;
    var ct = respHeader ? safeString(respHeader.getHeader('Content-Type')) : '';
    var ctLower = ct.toLowerCase();
    var mime = ctLower.split(';')[0].trim();
    var path = safeString(uri.getPath()).toLowerCase();

    if (/(image|audio|video)\//.test(mime)) {
        return { shouldSave: false, ext: '', reason: 'media content-type: ' + ct };
    }
    if (/application\/(octet-stream|pdf|zip|x-zip-compressed|x-gzip|gzip|x-7z-compressed|x-rar-compressed|x-tar|x-bzip2|x-bzip|x-xz|x-shockwave-flash)/.test(mime)) {
        return { shouldSave: false, ext: '', reason: 'binary/compressed content-type: ' + ct };
    }

    var map = {
        'text/html': 'html',
        'application/xhtml+xml': 'html',
        'application/javascript': 'js',
        'text/javascript': 'js',
        'application/x-javascript': 'js',
        'application/ecmascript': 'js',
        'text/ecmascript': 'js',
        'application/json': 'json',
        'text/json': 'json',
        'application/ld+json': 'json',
        'application/hal+json': 'json',
        'application/problem+json': 'json',
        'text/xml': 'xml',
        'application/xml': 'xml',
        'text/plain': 'txt'
    };
    if (map[mime]) {
        return { shouldSave: true, ext: map[mime], reason: 'allowed by content-type: ' + ct };
    }

    if (/\+json$/.test(mime)) {
        return { shouldSave: true, ext: 'json', reason: 'allowed by content-type(+json): ' + ct };
    }
    if (/\+xml$/.test(mime)) {
        return { shouldSave: true, ext: 'xml', reason: 'allowed by content-type(+xml): ' + ct };
    }

    if (/^text\//.test(mime)) {
        return { shouldSave: true, ext: 'txt', reason: 'allowed by content-type(text/*): ' + ct };
    }

    if (!mime || mime.length === 0) {
        if (/\.(html?|xhtml)$/.test(path)) return { shouldSave: true, ext: 'html', reason: 'allowed by URL extension' };
        if (/\.(js)$/.test(path)) return { shouldSave: true, ext: 'js', reason: 'allowed by URL extension' };
        if (/\.(json)$/.test(path)) return { shouldSave: true, ext: 'json', reason: 'allowed by URL extension' };
        if (/\.(xml)$/.test(path)) return { shouldSave: true, ext: 'xml', reason: 'allowed by URL extension' };
        if (/\.(txt|log)$/.test(path)) return { shouldSave: true, ext: 'txt', reason: 'allowed by URL extension' };
    }

    return { shouldSave: false, ext: '', reason: 'unsupported content-type: ' + (ct || 'unknown') };
}

function buildFileBaseFromUrlAndBody(uri, msg) {
    var path = safeString(uri.getPath());
    var lastSegment = extractLastSegment(path);
    if (!lastSegment || lastSegment.length === 0) lastSegment = 'index';
    lastSegment = safeStringForFilename(lastSegment, 80);

    var baseParts = [lastSegment];

    var query = safeString(uri.getQuery());
    var added = 0;
    var method = '';
    try { method = (msg.getRequestHeader().getMethod() || '').toUpperCase(); } catch (e) { method = ''; }

    // Include query params only when method is NOT GET
    if (method !== 'GET') {
        if (query && query.length > 0) {
            var pairs = query.split('&');
            for (var i = 0; i < pairs.length; i++) {
                if (added >= MAX_PARAM_PAIRS) break;
                var kv = pairs[i].split('=', 2);
                var k = safeDecode(kv[0]);
                var v = safeDecode(kv.length > 1 ? kv[1] : '');
                if (k.length > 0) {
                    baseParts.push(safeStringForFilename(k, 40));
                    if (v.length > 0) baseParts.push(safeStringForFilename(v, 40));
                    added++;
                }
            }
        }
    }

    if (added === 0) {
        try {
            var reqHeader = msg.getRequestHeader();
            var ct = reqHeader.getHeader('Content-Type');
            if (ct && /application\/x-www-form-urlencoded/i.test(ct)) {
                var body = safeString(msg.getRequestBody() ? msg.getRequestBody().toString() : '');
                if (body.length > 0) {
                    var bPairs = body.split('&');
                    for (var j = 0; j < bPairs.length; j++) {
                        if (added >= MAX_PARAM_PAIRS) break;
                        var bkv = bPairs[j].split('=', 2);
                        var bk = safeDecode(bkv[0]);
                        var bv = safeDecode(bkv.length > 1 ? bkv[1] : '');
                        if (bk.length > 0) {
                            baseParts.push(safeStringForFilename(bk, 40));
                            if (bv.length > 0) baseParts.push(safeStringForFilename(bv, 40));
                            added++;
                        }
                    }
                }
            }
        } catch (ignore) {}
    }

    var joined = baseParts.join('_');
    joined = joined.replace(/_+/g, '_').replace(/^_+|_+$/g, '');
    return joined;
}

function extractLastSegment(path) {
    if (!path) return '';
    var parts = path.split('/');
    var seg = '';
    for (var i = parts.length - 1; i >= 0; i--) {
        if (parts[i] && parts[i].length > 0) {
            seg = parts[i];
            break;
        }
    }
    if (!seg || seg.length === 0) return '';
    seg = seg.replace(/\.(html?|php|asp|aspx|jsp|do|action|json|xml|js|txt|log)$/i, '');
    if (!seg || seg.length === 0) seg = 'index';
    return seg;
}

function safeDecode(s) {
    if (!s) return '';
    try {
        return URLDecoder.decode(String(s), 'UTF-8');
    } catch (e) {
        return String(s);
    }
}

function safeString(v) {
    if (v === null || v === undefined) return '';
    return String(v);
}

function safeStringForFilename(s, maxLen) {
    if (!s) s = '';
    s = s.replace(/[\\\/:\*\?"<>\|]/g, '_').replace(/\s+/g, '_');
    s = s.replace(/_+/g, '_').replace(/^[_\.]+|[_\.]+$/g, '');
    if (s.length === 0) s = 'file';
    if (s.length > maxLen) s = s.substring(0, maxLen);
    return s;
}

function uniqueFile(dir, filename) {
    var f = new File(dir, filename);
    if (!f.exists()) return f;
    var dot = filename.lastIndexOf('.');
    var name = dot > 0 ? filename.substring(0, dot) : filename;
    var ext = dot > 0 ? filename.substring(dot) : '';
    var idx = 1;
    while (true) {
        var cand = new File(dir, name + '_' + idx + ext);
        if (!cand.exists()) return cand;
        idx++;
    }
}


