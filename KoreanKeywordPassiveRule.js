
// 스크립트 메타데이터 정의
function getName() {
    return '한글 키워드 탐지 (패시브 룰)';
}


function getDescription() {
    return 'HTTP 응답 본문에서 정의된 한글 키워드를 탐지하여 보안 경고를 발생시킵니다. HTTP 헤더와 HTML 메타 태그를 모두 확인하여 정확한 인코딩을 파악하고, 발견된 모든 키워드를 경고에 포함하여 상세 정보를 제공합니다.';
}


function getRisk() {
    // 리스크는 1(Low)로 설정하여, 정보성 경고로 활용합니다.
    return 1;
}


function getSolution() {
    return '응답 본문에서 민감한 정보가 포함되지 않도록 수정하거나, 개인정보가 노출되지 않도록 적절한 보안 조치를 취해야 합니다.';
}


// 스크립트 파라미터 정의
// ZAP UI에서 키워드 목록을 쉽게 관리할 수 있도록 스크립트 파라미터를 사용합니다.
function getParamNames() {
    return ['korean_keywords'];
}


// scan 함수 실행 전, 스크립트 파라미터에서 키워드 목록을 불러옵니다.
// init 함수가 호출되지 않을 경우를 대비하여 전역 변수에 기본값을 직접 할당합니다.
var keywords = ["관리자", "마스터", "어드민", "개발자", "권한", "상승", "개발", "임시", "백업", "테스트", "내부망", "업무망", "인트라넷", "다운로드"];
function init(script) {
    var keywordsParam = script.getParam("korean_keywords");
    if (keywordsParam && keywordsParam.length > 0) {
        // 콤마(,)로 구분된 문자열을 배열로 변환
        keywords = keywordsParam.split(',');
    }
}


// 스크립트의 핵심 로직을 포함하는 scan 함수
// ZAP이 HTTP 메시지를 가로챌 때마다 이 함수가 호출됩니다.
function scan(ps, msg, src) {
    var responseBody = msg.getResponseBody();
    if (!responseBody) {
        return;
    }


    // 1. 인코딩 감지 로직
    var encoding = "UTF-8"; // 기본 인코딩
    var contentTypeHeader = msg.getResponseHeader().getHeader("Content-Type");
    if (contentTypeHeader) {
        var charsetMatch = /charset=([\w-]+)/i.exec(contentTypeHeader);
        if (charsetMatch && charsetMatch.length > 1) {
            encoding = charsetMatch[1].toUpperCase();
        }
    }


    // 응답 헤더에 인코딩 정보가 없을 경우 HTML 메타 태그를 확인합니다.
    if (encoding === "UTF-8" && contentTypeHeader === null && msg.getResponseHeader().isHtml()) {
        var htmlBody = new java.lang.String(responseBody.getBytes(), "UTF-8");
        var metaCharsetMatch = /<meta\s+charset="([\w-]+)"/i.exec(htmlBody);
        if (metaCharsetMatch && metaCharsetMatch.length > 1) {
            encoding = metaCharsetMatch[1].toUpperCase();
        }
    }
   
    // 2. 인코딩을 적용하여 응답 본문 디코딩
    var entireBody;
    try {
        entireBody = new java.lang.String(responseBody.getBytes(), encoding);
    } catch (e) {
        entireBody = new java.lang.String(responseBody.getBytes(), "UTF-8");
    }


    // 3. 키워드 검색 및 상세 정보 기록
    var foundKeywords = [];
    for (var i = 0; i < keywords.length; i++) {
        var keyword = keywords[i];
        var regex = new RegExp(keyword, "g");
        var match;
       
        // 정규식 exec()를 사용하여 모든 매치된 결과를 찾습니다.
        while ((match = regex.exec(entireBody)) !== null) {
            foundKeywords.push(keyword);
        }
    }


    // 중복된 키워드를 제거하고 고유한 키워드만 남깁니다.
    var uniqueKeywords = [];
    for(var i = 0; i < foundKeywords.length; i++){
        if(uniqueKeywords.indexOf(foundKeywords[i]) === -1){
            uniqueKeywords.push(foundKeywords[i]);
        }
    }
   
    // 4. 경고 발생 로직
    if (uniqueKeywords.length > 0) {
        var otherInfo = "발견된 키워드: " + uniqueKeywords.join(', ');


        // raiseAlert 함수에 마지막 인자로 'msg' 객체를 추가하여 인자 개수 불일치 오류를 해결합니다.
        ps.raiseAlert(
            1, // Risk
            2, // Confidence
            '한글 민감 키워드 노출', // Alert Name
            'HTTP 응답 본문에서 민감한 한글 키워드가 발견되었습니다.', // Description
            msg.getRequestHeader().getURI().toString(), // URI
            '', // Param
            '', // Attack
            otherInfo, // Other info
            '응답 본문에서 민감한 정보를 제거하거나 적절한 보안 조치를 취하십시오.', // Solution
            uniqueKeywords[0], // Evidence (첫 번째 발견된 고유 키워드를 증거로 사용)
            0, // CWE ID
            0, // WASC ID
            msg // HttpMessage 객체 (historyId 대신)
        );
    }
}