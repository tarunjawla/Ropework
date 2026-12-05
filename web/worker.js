// Runs the real Ropework code away from the page, so the page never freezes.
import init, { Lab } from './pkg/ropework_web.js';

let lab;
const ready = init();

onmessage = async ({ data: { id, message, broken } }) => {
  try {
    await ready;
    if (message !== undefined) {
      if (lab) lab.encrypt(message);
      else lab = new Lab(message);
    }
    const { read, changed, faked, guess } = lab.attack(broken);
    postMessage({ id, read, changed, faked, guess });
  } catch (error) {
    postMessage({ id, error: String(error) });
  }
};
