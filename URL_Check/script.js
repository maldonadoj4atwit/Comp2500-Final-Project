const SHORTENERS = [ "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly" ] ;

const WORDS = [ "login", "verify", "account", "password", "secure", "update", "banking" ] ;

const BRANDS = [ "paypal", "google", "apple", "amazon", "microsoft", "netflix", "facebook", "chase", "wellsfargo", "bankofamerica" ] ;

const SWAPS = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" } ;

function realDomain( host ) {

  return host.split( "." ).slice( -2 ).join( "." ) ;

}

function normalize( text ) {

    return text.replace( /rn/g, "m" ).replace( /vv/g, "w" ).split( "" ).map( ( c ) => SWAPS[ c ] || c ).join( "" ) ;

 }

function scanUrl( raw ) {

  const input = raw.trim( ) ;

  if ( !input ) return { kind: "empty" } ;

  let u ;

  try { 

    u = new URL( input ) ; 

} 

catch { 
    
    return { kind: "invalid" } ; 

}

  let score = 0 ;

  const findings = [ ] ;

  const host = u.hostname.toLowerCase( ) ;

  if ( u.protocol === "http:" ) {

    score += 2 ;

    findings.push( "The URL uses HTTP instead of HTTPS." ) ;

  }

  if ( SHORTENERS.includes( host ) ) {

    score += 3 ;

    findings.push( "The URL uses a shortening service that hides its destination." ) ;

  }

  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test( host ) ;

  if ( isIp ) {

    score += 3 ;

    findings.push( "The URL uses an IP address instead of a normal domain name." ) ;

  }

  const full = input.toLowerCase() ;

  for ( const w of WORDS ) {

    if ( full.includes( w ) ) {

      score += 1 ;

      findings.push( "The URL contains suspicious wording: " + w ) ;

    }

  }

  if ( !isIp && host.split( "." ).length > 3 ) {

    score += 2 ;

    findings.push( "The URL contains an unusually large number of subdomains." ) ;

  }

  if ( u.username || u.password ) {

    score += 4 ;

    findings.push( "The URL hides its real destination with an @ sign. It actually goes to " + host + "." ) ;

  }

  if ( host.split( "." ).some( ( part ) => part.startsWith( "xn--" ) ) ) {

    score += 3 ;

    findings.push( "The domain uses special look-alike letters (xn-- encoding) that can imitate a real site." ) ;

  }

  if ( !isIp ) {

    const domain = realDomain( host ) ;

    const domainName = domain.split( "." )[ 0 ] || "" ;

    for ( const brand of BRANDS ) {

      if ( domainName === brand ) continue ;

      if ( host.includes( brand ) ) {

        score += 4 ;

        findings.push( "The URL mentions " + brand + " but the real domain is " + domain + "." ) ;

        break ;

      }

      if ( normalize( domainName ).includes( brand ) ) {

        score += 4 ;

        findings.push( "The domain " + domain + " imitates " + brand + " using look-alike characters." ) ;

        break ;

      }

    }

  }

  score = Math.min( score, 10 ) ;

  const level = score >= 6 ? "HIGH RISK" : score >= 3 ? "SUSPICIOUS" : "LOW RISK" ;

  return { 

    kind: "ok", score, level, findings } ;

}

document.getElementById( "scanBtn" ).addEventListener( "click", handleScan ) ;

document.getElementById( "urlInput" ).addEventListener( "keydown", ( e ) => {

  if ( e.key === "Enter" ) handleScan( ) ;

} ) ;

function handleScan( ) {

  const input = document.getElementById( "urlInput" ).value ;

  const res = scanUrl( input ) ;

  const resultDiv = document.getElementById( "resultArea" ) ;

  const errorMsg = document.getElementById( "errorMsg" ) ;

  const badge = document.getElementById( "riskBadge" ); 

  const scoreText = document.getElementById( "scoreText" ) ;

  const list = document.getElementById( "findingsList" ) ;

  errorMsg.textContent = "" ;

  list.innerHTML = "" ;

  if ( res.kind === "empty" ) {

    resultDiv.classList.add( "hidden" ) ;

    errorMsg.textContent = "Please enter a URL to scan." ;

    return ;

  }

  if ( res.kind === "invalid" ) {

    resultDiv.classList.add( "hidden" ) ;

    errorMsg.textContent = "Please enter a valid URL (e.g. https://example.com)." ;

    return ;

  }

  resultDiv.classList.remove( "hidden" ) ;

  scoreText.textContent = res.score + " / 10" ;

  badge.textContent = res.level ;

  badge.className = "badge " + ( res.level === "HIGH RISK" ? "high" : res.level === "SUSPICIOUS" ? "suspicious" : "low" ) ;

  if ( res.findings.length === 0 ) {

    const li = document.createElement( "li" ) ;

    li.textContent = "No suspicious indicators detected." ;

    list.appendChild( li ) ;

  } else {

    res.findings.forEach( ( f ) => {

      const li = document.createElement( "li" ) ;

      li.textContent = f ;

      list.appendChild( li ) ;

    } ) ;

  }

}
