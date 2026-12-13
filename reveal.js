/* "Show passphrase" checkboxes for the passphrase forms.
   Fields go back to hidden on submit, when the app locks, and when you switch away. */
(() => {
"use strict";
const toggles = [];
function hideAll() {
  for (const t of toggles) { t.cb.checked = false; t.fields.forEach(i => { i.type = "password"; }); }
}
for (const id of ["lockForm", "askForm", "cpForm"]) {
  const form = document.getElementById(id);
  if (!form) continue;
  const fields = [...form.querySelectorAll("input[type=password]")];
  fields.forEach(i => { i.dataset.pw = "1"; i.autocapitalize = "off"; i.spellcheck = false; });
  const label = document.createElement("label");
  label.className = "show";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  label.append(cb, document.createTextNode("Show passphrase"));
  cb.addEventListener("change", () => fields.forEach(i => { i.type = cb.checked ? "text" : "password"; }));
  form.querySelector(".row").before(label);
  form.addEventListener("submit", hideAll, true);
  toggles.push({ cb, fields });
}
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") hideAll(); });
new MutationObserver(hideAll).observe(document.getElementById("lock"), { attributes: true, attributeFilter: ["hidden"] });
new MutationObserver(hideAll).observe(document.getElementById("ask"), { attributes: true, attributeFilter: ["hidden"] });
})();
