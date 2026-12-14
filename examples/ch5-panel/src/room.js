const statusLine = document.getElementById('connection');
const controls = document.querySelectorAll('ch5-button, ch5-slider, ch5-textinput');
const levelJoin = document.getElementById('level').getAttribute('receiveStateValue');
CrComLib.subscribeState('n', levelJoin, (value) => {
  document.getElementById('percent').textContent = `${value}%`;
});

CrComLib.subscribeState('b', 'Csig.All_Control_Systems_Online_fb', (online) => {
  document.body.classList.toggle('online', online);
  statusLine.textContent = online ? 'Connected' : 'Offline · controls paused';
  for (const control of controls) control.disabled = !online;
});
