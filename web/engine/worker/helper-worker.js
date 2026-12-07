import { roundtableFsServe } from './fs-helper.js';
import { roundtableNetServe } from './net-helper.js';
addEventListener('unhandledrejection', e => postMessage({ failure: 'FILES_REJECTION', kind: e.reason?.name }));
onmessage = e => {
  if (Number.isSafeInteger(e.data?.resumeProbe)) {
    postMessage({ resumeReply: e.data.resumeProbe });
    return;
  }
  try {
    roundtableFsServe(e.data.fsShared, e.data.fsPort);
    roundtableNetServe(e.data.netShared, e.data.netPort, e.data.prepareElectrum);
    postMessage({ filesReady: true, resumeProtocol: 1 });
  } catch (error) {
    postMessage({ failure: 'FILES_START', kind: error?.name });
  }
};
