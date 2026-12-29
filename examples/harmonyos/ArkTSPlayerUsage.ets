// SPDX-License-Identifier: MIT
// Minimal HarmonyOS NEXT (ArkTS) integration example for libwidevine_player.so.
// Demonstrates:
//   1. Widevine CDM v10 initialization & generic PSSH -> License exchange
//   2. Aspect-ratio-exact XComponent sizing via UIContext.vp2px()
//   3. TSFN push-driven state updates with 0 Hz polling while paused
//   4. License renewal and display output state reporting

import nativePlayer, { WidevinePlayerSnapshot } from 'libwidevine_player.so';
import { common } from '@kit.AbilityKit';
import { display } from '@kit.ArkUI';

interface CdmInitResult { ok: boolean; version?: string; error?: string; }
interface CdmChallengeResult { ok: boolean; sessionId: string; challengeB64: string; challengeBytes: number; error?: string; }
interface CdmUpdateResult { ok: boolean; usableKeys: number; error?: string; }

export interface LicenseExchangeHandler {
  // Send raw Base64 Widevine challenge to your DRM license server and return Base64 license response.
  exchangeLicense(challengeB64: string, sessionId: string): Promise<string>;
}

export interface StreamSource {
  psshB64: string;
  serverCertB64?: string;
  videoUrl: string;
  videoSidxOffset?: number;
  videoSidxSize?: number;
  videoWidth: number;
  videoHeight: number;
  audioUrl?: string;
  audioSidxOffset?: number;
  audioSidxSize?: number;
  userAgent?: string;
}

@Component
export struct WidevineVideoSurface {
  @Prop source: StreamSource;
  licenseHandler?: LicenseExchangeHandler;

  @State videoWidth: number = 1920;
  @State videoHeight: number = 1080;
  @State areaWidthVp: number = 360;
  @State areaHeightVp: number = 202;
  @State coverMode: boolean = false;
  @State isPlaying: boolean = false;
  @State positionSec: number = 0;
  @State durationSec: number = 0;
  @State errorMessage: string = '';

  private xController: XComponentController = new XComponentController();
  private surfaceId: string = '';
  private surfaceWpx: number = 1920;
  private surfaceHpx: number = 1080;
  private playerId: number = -1;
  private drmSessionId: string = '';
  private pollTimer: number = -1;
  private disposed: boolean = false;
  private storageDir: string = '';
  private readonly onDisplayChange = (_id: number): void => { this.reportOutputState(); };
  private readonly onCaptureChange = (_captured: boolean): void => { this.reportOutputState(); };

  aboutToAppear(): void {
    try {
      display.on('add', this.onDisplayChange);
      display.on('remove', this.onDisplayChange);
      display.on('captureStatusChange', this.onCaptureChange);
    } catch (_e) {
      // Cannot observe changes: reportOutputState() still runs before each license request.
    }
  }

  // Reports what the system actually says; anything undeterminable stays "unknown".
  private async reportOutputState(): Promise<void> {
    let state = 0;
    try {
      const displays = await display.getAllDisplays();
      state = (displays.length === 1 && !display.isCaptured()) ? 1 : 2;
    } catch (_e) {
      state = 0;
    }
    nativePlayer.cdmSetOutputState(state);
  }

  private async renewLicense(sessionId: string, challengeB64: string): Promise<void> {
    if (this.disposed || !this.licenseHandler || sessionId !== this.drmSessionId) return;
    try {
      const licenseB64 = await this.licenseHandler.exchangeLicense(challengeB64, sessionId);
      if (this.disposed || sessionId !== this.drmSessionId) return;
      const res = JSON.parse(
        nativePlayer.cdmUpdateSession(this.storageDir, sessionId, licenseB64)
      ) as CdmUpdateResult;
      if (!res.ok) this.errorMessage = `License renewal failed: ${res.error ?? 'unknown'}`;
    } catch (_e) {
      if (!this.disposed) this.errorMessage = 'License renewal request failed';
    }
  }

  private computeVideoBoxWidthVp(): number {
    if (this.areaWidthVp <= 0 || this.areaHeightVp <= 0) return 360;
    if (this.coverMode) return this.areaWidthVp;
    const vw = this.videoWidth > 0 ? this.videoWidth : 16;
    const vh = this.videoHeight > 0 ? this.videoHeight : 9;
    const vidAsp = vw / vh;
    const boxAsp = this.areaWidthVp / this.areaHeightVp;
    return boxAsp > vidAsp ? Math.max(1, this.areaHeightVp * vidAsp) : this.areaWidthVp;
  }

  private computeVideoBoxHeightVp(): number {
    if (this.areaWidthVp <= 0 || this.areaHeightVp <= 0) return 202;
    if (this.coverMode) return this.areaHeightVp;
    const vw = this.videoWidth > 0 ? this.videoWidth : 16;
    const vh = this.videoHeight > 0 ? this.videoHeight : 9;
    const vidAsp = vw / vh;
    const boxAsp = this.areaWidthVp / this.areaHeightVp;
    return boxAsp > vidAsp ? this.areaHeightVp : Math.max(1, this.areaWidthVp / vidAsp);
  }

  aboutToDisappear(): void {
    this.disposed = true;
    clearTimeout(this.pollTimer);
    try {
      display.off('add', this.onDisplayChange);
      display.off('remove', this.onDisplayChange);
      display.off('captureStatusChange', this.onCaptureChange);
    } catch (_e) {
      // Nothing was registered.
    }
    nativePlayer.cdmSetMessageCallback(null);
    if (this.playerId > 0) {
      const pid = this.playerId;
      this.playerId = -1;
      nativePlayer.setEventCallback(pid, null);
      nativePlayer.destroyPlayer(pid);
    }
    if (this.drmSessionId) {
      nativePlayer.cdmCloseSession(this.drmSessionId);
      this.drmSessionId = '';
    }
  }

  private async startPlayback(): Promise<void> {
    if (!this.surfaceId || !this.licenseHandler) return;
    const ctx = this.getUIContext().getHostContext() as common.UIAbilityContext | undefined;
    if (!ctx) return;
    const storageDir = `${ctx.filesDir}/widevine_cdm`;
    this.storageDir = storageDir;

    // 1. Initialize Widevine CDM (loads libwvs.so globally, then libwidevinecdm.so)
    const initRes = JSON.parse(nativePlayer.cdmEnsureInitialized(storageDir)) as CdmInitResult;
    if (!initRes.ok) {
      this.errorMessage = `CDM init failed: ${initRes.error ?? 'unknown'}`;
      return;
    }

    // 2. Optional service certificate
    if (this.source.serverCertB64) {
      const certRes = JSON.parse(
        nativePlayer.cdmSetServerCertificate(storageDir, this.source.serverCertB64)
      ) as CdmInitResult;
      if (!certRes.ok) {
        this.errorMessage = `ServerCertificate failed: ${certRes.error ?? 'unknown'}`;
        return;
      }
    }

    // Handle renewals and report the real output state before requesting a license
    nativePlayer.cdmSetMessageCallback((sessionId: string, _type: number, challengeB64: string) => {
      this.renewLicense(sessionId, challengeB64);
    });
    await this.reportOutputState();
    if (this.disposed) return;

    // 3. Create session & generate Widevine license challenge from PSSH box
    const chRes = JSON.parse(
      nativePlayer.cdmCreateSessionAndChallenge(storageDir, this.source.psshB64)
    ) as CdmChallengeResult;
    if (!chRes.ok) {
      this.errorMessage = `Challenge failed: ${chRes.error ?? 'unknown'}`;
      return;
    }
    this.drmSessionId = chRes.sessionId;

    // 4. Exchange challenge with your DRM license server
    const licenseB64 = await this.licenseHandler.exchangeLicense(chRes.challengeB64, chRes.sessionId);
    if (this.disposed) return;

    const updRes = JSON.parse(
      nativePlayer.cdmUpdateSession(storageDir, this.drmSessionId, licenseB64)
    ) as CdmUpdateResult;
    if (!updRes.ok) {
      this.errorMessage = `License update failed: ${updRes.error ?? 'unknown'}`;
      return;
    }

    // 5. Launch native 4-thread C++17 playback engine
    this.videoWidth = this.source.videoWidth;
    this.videoHeight = this.source.videoHeight;
    this.playerId = nativePlayer.createPlayer({
      videoUrl: this.source.videoUrl,
      videoSidxOffset: this.source.videoSidxOffset ?? 0,
      videoSidxSize: this.source.videoSidxSize ?? 0,
      videoWidth: this.source.videoWidth,
      videoHeight: this.source.videoHeight,
      audioUrl: this.source.audioUrl ?? '',
      audioSidxOffset: this.source.audioSidxOffset ?? 0,
      audioSidxSize: this.source.audioSidxSize ?? 0,
      surfaceId: this.surfaceId,
      surfaceWidth: this.surfaceWpx,
      surfaceHeight: this.surfaceHpx,
      startPositionSec: 0,
      autoplay: true,
      muted: false,
      audioDelaySec: 0,
      userAgent: this.source.userAgent ?? 'Mozilla/5.0 (X11; Linux aarch64) Chrome/134.0.0.0'
    });
    if (this.playerId <= 0) {
      this.errorMessage = 'Failed to create native player';
      return;
    }

    nativePlayer.setEventCallback(this.playerId, () => {
      if (!this.disposed && this.playerId > 0) {
        this.pollNow();
      }
    });
    this.schedulePoll(80);
  }

  private schedulePoll(delayMs: number): void {
    clearTimeout(this.pollTimer);
    this.pollTimer = setTimeout(() => this.pollNow(), delayMs);
  }

  private pollNow(): void {
    clearTimeout(this.pollTimer);
    if (this.disposed || this.playerId <= 0) return;
    const snap: WidevinePlayerSnapshot = nativePlayer.pollPlayer(this.playerId);
    this.isPlaying = snap.playing;
    this.positionSec = snap.positionSec;
    this.durationSec = snap.durationSec;
    if (snap.videoWidth > 0 && snap.videoHeight > 0) {
      this.videoWidth = snap.videoWidth;
      this.videoHeight = snap.videoHeight;
    }
    if (snap.errorCode !== 0) {
      this.errorMessage = snap.errorMessage || `Player error ${snap.errorCode}`;
      return;
    }
    if (snap.playing || snap.buffering || snap.seeking || !snap.started) {
      this.schedulePoll(snap.started && !snap.seeking ? 200 : 80);
    }
    // 0 Hz polling when paused and settled; TSFN callback wakes immediately on state changes.
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      XComponent({
        id: 'widevine_surface',
        type: XComponentType.SURFACE,
        controller: this.xController
      })
        .width(this.computeVideoBoxWidthVp())
        .height(this.computeVideoBoxHeightVp())
        .onLoad(() => {
          this.surfaceId = this.xController.getXComponentSurfaceId();
          const uiCtx = this.getUIContext();
          this.surfaceWpx = Math.max(1, Math.round(uiCtx.vp2px(this.computeVideoBoxWidthVp())));
          this.surfaceHpx = Math.max(1, Math.round(uiCtx.vp2px(this.computeVideoBoxHeightVp())));
          this.startPlayback();
        })
        .onAreaChange((_oldVal, newVal) => {
          const uiCtx = this.getUIContext();
          this.surfaceWpx = Math.max(1, Math.round(uiCtx.vp2px(Number(newVal.width))));
          this.surfaceHpx = Math.max(1, Math.round(uiCtx.vp2px(Number(newVal.height))));
          if (this.playerId > 0 && this.surfaceId) {
            nativePlayer.setSurface(this.playerId, this.surfaceId, this.surfaceWpx, this.surfaceHpx);
          }
        })
    }
    .width('100%')
    .height('100%')
    .backgroundColor(Color.Black)
    .onAreaChange((_oldVal, newVal) => {
      this.areaWidthVp = Number(newVal.width);
      this.areaHeightVp = Number(newVal.height);
    })
  }
}
