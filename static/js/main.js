const menuButton = document.querySelector(".menu-toggle");

menuButton.addEventListener("click", () => {
  const isOpen = document.body.classList.toggle("nav-open");
  menuButton.setAttribute("aria-expanded", isOpen);
});
