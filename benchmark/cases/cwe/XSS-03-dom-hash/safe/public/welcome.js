// XSS-03, safe: the fragment is written as text, so markup is shown, not run.
const name = decodeURIComponent(window.location.hash.slice(1));
if (name) {
  document.getElementById('welcome').textContent = 'Welcome back, ' + name; // @bench safe-line
}
