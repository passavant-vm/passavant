// Le module « util » de node n existe pas dans le navigateur : une dépendance du SDK (generate-function, par
// @near-js/accounts → is-my-json-valid) n en utilise que format(). Remplacement minimal pour l assemblage.
function format(f, ...a) {
  let i = 0;
  const s = String(f).replace(/%[sdifjoO%]/g, (m) => (m === "%%" ? "%" : i < a.length ? (m === "%j" ? JSON.stringify(a[i++]) : String(a[i++])) : m));
  return [s, ...a.slice(i).map(String)].join(" ");
}
module.exports = { format };
