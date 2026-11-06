function checkQuiz(button, isCorrect, explanation) {
  const container = button.closest('.quiz-container');
  const buttons = container.querySelectorAll('.option-btn');
  const feedback = container.querySelector('.feedback-box');
  
  buttons.forEach(btn => {
    btn.disabled = true;
    if (btn.dataset.correct === "true") {
      btn.classList.add('correct');
    }
  });

  if (isCorrect) {
    button.classList.add('correct');
    feedback.className = 'feedback-box correct';
    feedback.innerHTML = `<strong>Chính xác!</strong> ${explanation}`;
  } else {
    button.classList.add('incorrect');
    feedback.className = 'feedback-box incorrect';
    feedback.innerHTML = `<strong>Chưa chính xác!</strong> ${explanation}`;
  }
}
