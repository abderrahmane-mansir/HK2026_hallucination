// Infobulles des graphiques et envoi automatique des filtres. Sans JavaScript, la console reste utilisable.
const bulle = document.getElementById("bulle");
document.addEventListener("pointermove", e => {
  const c = e.target.closest("[data-info]");
  bulle.style.opacity = c ? 1 : 0;
  if (!c) return;
  bulle.textContent = c.dataset.info;
  bulle.style.left = Math.min(e.clientX + 14, innerWidth - bulle.offsetWidth - 8) + "px";
  bulle.style.top = Math.min(e.clientY + 14, innerHeight - bulle.offsetHeight - 8) + "px";
});
document.querySelectorAll("select[data-auto]").forEach(s => s.addEventListener("change", () => s.form.requestSubmit()));
