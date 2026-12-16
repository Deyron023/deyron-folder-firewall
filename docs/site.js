(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const regular = event => !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;

  function revealDetails() {
    const target = document.getElementById(location.hash.slice(1));
    if (target && target.tagName === "DETAILS") target.open = true;
  }
  window.addEventListener("hashchange", revealDetails);
  document.querySelectorAll('a[href="#verification"], a[href="#portee"]').forEach(link => {
    link.addEventListener("click", () => { $(link.hash.slice(1)).open = true; });
  });
  revealDetails();

  if (navigator.clipboard && window.isSecureContext) {
    $("copy").hidden = false;
    $("copy").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("digest").textContent);
        $("feedback").textContent = "Empreinte copiée.";
      } catch {
        $("feedback").textContent = "Sélectionnez le texte pour le copier.";
      }
    });
  }

  const menu = $("menu");
  menu.hidden = false;
  function showNav(open) {
    menu.setAttribute("aria-expanded", String(open));
  }
  menu.addEventListener("click", () => showNav(menu.getAttribute("aria-expanded") !== "true"));
  document.addEventListener("click", event => {
    if (!menu.contains(event.target)) showNav(false);
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
      showNav(false);
      menu.focus();
    }
  });

  // Courbes derrière la galerie.
  const waves = $("waves");
  function curve(path, gradient, opacity) {
    const line = document.createElementNS("http://www.w3.org/2000/svg", "path");
    line.setAttribute("d", path);
    line.setAttribute("stroke", "url(#" + gradient + ")");
    line.setAttribute("opacity", opacity);
    waves.append(line);
  }
  for (let i = 0; i < 21; i++) {
    curve(`M-20 ${530+i*9} C${250+i*8} ${520+i*8} ${110+i*9} ${90+i*4} ${540+i*5} ${85-i*4} S${895+i*6} ${90+i*9} 1175 ${-96+i*10}`, "lilas", .18 + .19 * i/21);
    curve(`M${190+i*9} 808 C${380+i*8} ${545+i*7} ${665+i*5} ${720-i*4} ${907+i*3} ${497+i*5} S${1070+i*4} ${310+i*5} 1200 ${286+i*8}`, "corail", .36 - .24*i/21);
  }

  const links = [...document.querySelectorAll("[data-view]")];
  const shots = links.map(a => ({ url: a.href, alt: a.dataset.alt, label: a.textContent.trim() }));
  const dialog = $("viewer");
  const full = $("full");
  let fromGuide = false;
  let active = 0;
  let slide = 0;

  function select(index) {
    active = index;
    const shot = shots[index];
    links.forEach((link, i) => {
      if (i === index) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
    $("shot").src = $("zoom").href = $("expand").href = shot.url;
    $("shot").alt = shot.alt;
    $("zoom").setAttribute("aria-label", "Agrandir la vue. " + shot.label);
  }
  links.forEach((link, i) => {
    link.addEventListener("click", event => {
      if (!regular(event)) return;
      event.preventDefault();
      select(i);
    });
    link.addEventListener("keydown", event => {
      if (!["ArrowLeft","ArrowRight"].includes(event.key)) return;
      event.preventDefault();
      select((i + (event.key === "ArrowRight" ? 1 : -1) + links.length) % links.length);
      links[active].focus();
    });
  });
  function zoom(enabled) {
    const frame = full.parentElement;
    const size = Math.max(full.naturalWidth, 2 * full.getBoundingClientRect().width);
    frame.style.setProperty("--zoom-width", size + "px");
    frame.classList.toggle("big", enabled);
    $("size").setAttribute("aria-pressed", String(enabled));
    $("size").title = enabled ? "Réduire" : "Zoomer";
    $("size").setAttribute("aria-label", $("size").title);
    frame.scrollTo(0, 0);
  }
  function show(index) {
    slide = (index + shots.length) % shots.length;
    zoom(false);
    full.alt = shots[slide].alt;
    full.src = shots[slide].url;
    $("caption").textContent = shots[slide].label;
  }
  if (typeof dialog.showModal === "function") {
    for (const link of [$("zoom"), $("expand"), $("setup")]) {
      link.addEventListener("click", event => {
        if (!regular(event)) return;
        event.preventDefault();
        fromGuide = link === $("setup");
        show(fromGuide ? 2 : active);
        dialog.showModal();
      });
    }
    dialog.addEventListener("close", () => { if (!fromGuide) select(slide); });
    $("prev").onclick = () => show(slide - 1);
    $("next").onclick = () => show(slide + 1);
    $("close").onclick = () => dialog.close();
    $("size").onclick = full.onclick = () => zoom(!full.parentElement.classList.contains("big"));
    dialog.addEventListener("keydown", event => {
      if (event.target === full.parentElement && full.parentElement.classList.contains("big")) return;
      if (event.key === "ArrowLeft") show(slide - 1);
      if (event.key === "ArrowRight") show(slide + 1);
    });
    dialog.addEventListener("click", event => {
      if (event.target === dialog) dialog.close();
    });
  }
})();
