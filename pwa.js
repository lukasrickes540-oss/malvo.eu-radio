(() => {
  const standalone = () =>
    (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
    navigator.standalone === true;

  if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/service-worker.js", { scope: "/" })
        .catch(error => console.warn("MALVO App-Service konnte nicht gestartet werden:", error));
    }, { once: true });
  }

  if (standalone()) { document.documentElement.classList.add("malvo-standalone"); return; }
  try { if (sessionStorage.getItem("malvo-pwa-dismissed") === "1") return; } catch (_) {}

  let installPrompt = null;
  const isAppleMobile = /iPad|iPhone|iPod/.test(navigator.userAgent) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);

  const style = document.createElement("style");
  style.textContent = `
    #malvo-pwa-banner{position:fixed;z-index:10050;left:50%;bottom:calc(14px + env(safe-area-inset-bottom));transform:translateX(-50%);width:min(560px,calc(100vw - 24px));display:flex;align-items:center;gap:12px;padding:12px 14px;border:1px solid rgba(212,175,55,.48);border-radius:17px;background:linear-gradient(110deg,rgba(10,10,9,.98),rgba(38,29,12,.98));box-shadow:0 12px 38px #0009,0 0 24px #d4af3728;color:#f5f7ff;font:600 14px system-ui,sans-serif;backdrop-filter:blur(14px)}
    #malvo-pwa-banner .malvo-pwa-mark{width:38px;height:38px;flex:none;border-radius:12px;background:#0b1536 url('/malvo-icon-192.png') center/cover no-repeat;box-shadow:0 0 14px #167dff55}
    #malvo-pwa-banner .malvo-pwa-copy{flex:1;min-width:0;line-height:1.35}
    #malvo-pwa-banner .malvo-pwa-copy small{display:block;color:#c7b98e;font-weight:400;margin-top:3px}
    #malvo-pwa-install{border:0;border-radius:11px;padding:10px 13px;background:linear-gradient(100deg,#f7e7b0,#9a7020);color:#171107;font:700 13px system-ui,sans-serif;white-space:nowrap;cursor:pointer}
    #malvo-pwa-close{border:0;background:transparent;color:#c7b98e;font-size:22px;line-height:1;padding:3px;cursor:pointer}
    @media(prefers-reduced-motion:no-preference){#malvo-pwa-banner{animation:malvo-pwa-in .28s ease-out}@keyframes malvo-pwa-in{from{opacity:0;translate:0 12px}to{opacity:1;translate:0 0}}}
    @media(max-width:420px){#malvo-pwa-banner{gap:8px;padding:10px}#malvo-pwa-install{padding:10px 9px;font-size:12px}#malvo-pwa-banner .malvo-pwa-copy{font-size:13px}}
  `;
  document.head.append(style);

  const banner = document.createElement("aside");
  banner.id = "malvo-pwa-banner";
  banner.setAttribute("role", "region");
  banner.setAttribute("aria-label", "MALVO App installieren");

  const mark = document.createElement("span");
  mark.className = "malvo-pwa-mark";
  mark.setAttribute("aria-hidden", "true");

  const copy = document.createElement("span");
  copy.className = "malvo-pwa-copy";
  copy.append(document.createTextNode("MALVO.EU RADIO als App"));
  const small = document.createElement("small");
  small.textContent = "Schnell vom Startbildschirm öffnen.";
  copy.append(small);

  const install = document.createElement("button");
  install.id = "malvo-pwa-install";
  install.type = "button";
  install.textContent = "Installieren";

  const close = document.createElement("button");
  close.id = "malvo-pwa-close";
  close.type = "button";
  close.setAttribute("aria-label", "Hinweis schließen");
  close.textContent = "×";

  const dismiss = () => {
    banner.remove();
    try { sessionStorage.setItem("malvo-pwa-dismissed", "1"); } catch (_) {}
  };

  close.addEventListener("click", dismiss);
  install.addEventListener("click", async () => {
    if (installPrompt) {
      install.disabled = true;
      installPrompt.prompt();
      const choice = await installPrompt.userChoice.catch(() => ({ outcome: "dismissed" }));
      installPrompt = null;
      install.disabled = false;
      if (choice.outcome === "accepted") banner.remove();
      else install.textContent = "Nochmal versuchen";
      return;
    }
    if (isAppleMobile) {
      alert('Auf iPhone oder iPad: Tippe in Safari auf „Teilen“ und dann auf „Zum Home-Bildschirm“.');
    } else {
      alert('Öffne das Browser-Menü ⋮ und wähle „App installieren“ oder „Zum Startbildschirm hinzufügen“.');
    }
  });

  banner.append(mark, copy, install, close);
  document.body.append(banner);

  window.addEventListener("beforeinstallprompt", event => {
    event.preventDefault();
    installPrompt = event;
    install.textContent = "App installieren";
  });

  window.addEventListener("appinstalled", () => {
    installPrompt = null;
    banner.remove();
  });
})();