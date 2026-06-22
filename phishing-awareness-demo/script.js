const form = document.querySelector("#training-form");
const lesson = document.querySelector("#lesson");

form.addEventListener("submit", (event) => {
  event.preventDefault();
  form.reset();
  lesson.hidden = false;
});
