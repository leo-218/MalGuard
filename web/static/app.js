const printButton = document.getElementById("print-report");
if (printButton) printButton.addEventListener("click", () => window.print());
for (const form of document.querySelectorAll('form[enctype="multipart/form-data"]')) {
  form.addEventListener("submit", () => {
    const button = form.querySelector('button[type="submit"]');
    if (button) { button.disabled = true; button.textContent = "Đang phân tích…"; }
  });
}
