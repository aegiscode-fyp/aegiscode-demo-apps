// XSS-03, vulnerable: the fragment (#name) is written as HTML, so #<img src=x onerror=alert(1)>
// runs script. This is DOM-based XSS: the payload never reaches the server.
const name = decodeURIComponent(window.location.hash.slice(1));
if (name) {
  document.getElementById('welcome').innerHTML = 'Welcome back, ' + name; // @bench vuln-line
}
