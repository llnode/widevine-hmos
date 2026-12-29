export interface WidevinePlayerConfig {
  videoUrl: string;
  videoSidxOffset: number;
  videoSidxSize: number;
  videoWidth: number;
  videoHeight: number;
  audioUrl: string;
  audioSidxOffset: number;
  audioSidxSize: number;
  surfaceId: string;
  surfaceWidth: number;
  surfaceHeight: number;
  startPositionSec: number;
  autoplay: boolean;
  muted: boolean;
  audioDelaySec: number;
  userAgent: string;
  customHeaderName?: string;
  customHeaderValue?: string;
}

export interface WidevinePlayerSnapshot {
  started: boolean;
  playing: boolean;
  paused: boolean;
  buffering: boolean;
  seeking: boolean;
  completed: boolean;
  positionSec: number;
  durationSec: number;
  bufferedSec: number;
  videoWidth: number;
  videoHeight: number;
  droppedFrames: number;
  decodedFps: number;
  audioSampleRate: number;
  audioChannels: number;
  errorCode: number;
  errorMessage: string;
}

export const cdmEnsureInitialized: (storageDir: string) => string;
export const cdmSetServerCertificate: (storageDir: string, certB64: string) => string;
export const cdmCreateSessionAndChallenge: (storageDir: string, psshB64: string) => string;
export const cdmUpdateSession: (storageDir: string, sessionId: string, respB64: string) => string;
export const cdmCloseSession: (sessionId: string) => boolean;
/**
 * Receives CDM messages that arrive after the initial challenge, mainly license renewals.
 * Send challengeB64 to the license server, then pass the reply to cdmUpdateSession().
 * messageType: 0 = request, 1 = renewal, 2 = release, 3 = individualization.
 * One process-wide callback; setting a new one replaces the previous one, null removes it.
 */
export const cdmSetMessageCallback: (
  cb: ((sessionId: string, messageType: number, challengeB64: string) => void) | null
) => void;
/**
 * Reports the actual display topology used to answer the CDM's output protection queries.
 * 0 = unknown (default, queries fail), 1 = built-in panel only,
 * 2 = external / mirrored / cast / captured output. HDCP is never claimed.
 */
export const cdmSetOutputState: (state: number) => void;

export const createPlayer: (config: WidevinePlayerConfig) => number;
export const setEventCallback: (playerId: number, cb: (() => void) | null) => void;
export const pollPlayer: (playerId: number) => WidevinePlayerSnapshot;
export const setPlaying: (playerId: number, playing: boolean) => void;
export const seek: (playerId: number, positionSec: number) => void;
export const setSpeed: (playerId: number, speed: number) => void;
export const setMuted: (playerId: number, muted: boolean) => void;
export const setAudioDelay: (playerId: number, delaySec: number) => void;
export const setSurface: (playerId: number, surfaceId: string, width: number, height: number) => void;
export const setVideoFitMode: (playerId: number, cover: boolean) => void;
export const switchVideoTrack: (
  playerId: number,
  url: string,
  sidxOffset: number,
  sidxSize: number,
  width: number,
  height: number
) => void;
export const switchAudioTrack: (
  playerId: number,
  url: string,
  sidxOffset: number,
  sidxSize: number
) => void;
export const destroyPlayer: (playerId: number) => void;
