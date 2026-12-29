#pragma once
// SPDX-License-Identifier: MIT

#include "rcp_fetcher.hpp"
#include "wv_cdm_host.hpp"

#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <native_window/external_window.h>

#include <algorithm>
#include <cstdint>
#include <string>

namespace wv_hmos {

// HarmonyOS NativeWindow + EGL + OpenGL ES 3.0 BT.709 I420 YUV Renderer.
// Handles non-packed plane strides via GL_UNPACK_ROW_LENGTH and exact aspect-ratio
// preservation in fit (letterbox/pillarbox) or cover modes.
class GlesYuvRenderer {
public:
    GlesYuvRenderer() = default;
    ~GlesYuvRenderer() { Detach(); }

    bool Attach(uint64_t surfaceId, int surfW, int surfH) {
        Detach();
        if (surfaceId == 0) return false;
        int32_t ret = OH_NativeWindow_CreateNativeWindowFromSurfaceId(surfaceId, &nativeWin_);
        if (ret != 0 || !nativeWin_) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
                "CreateNativeWindowFromSurfaceId(%{public}llu) failed: %{public}d",
                static_cast<unsigned long long>(surfaceId), ret);
            nativeWin_ = nullptr;
            return false;
        }
        surfaceW_ = surfW > 0 ? surfW : 1280;
        surfaceH_ = surfH > 0 ? surfH : 720;
        OH_NativeWindow_NativeWindowHandleOpt(nativeWin_, SET_BUFFER_GEOMETRY, surfaceW_, surfaceH_);

        display_ = eglGetDisplay(EGL_DEFAULT_DISPLAY);
        if (display_ == EGL_NO_DISPLAY) {
            Detach();
            return false;
        }
        EGLint major = 0, minor = 0;
        if (!eglInitialize(display_, &major, &minor)) {
            Detach();
            return false;
        }

        const EGLint cfgAttribs[] = {
            EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
            EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
            EGL_RED_SIZE, 8,
            EGL_GREEN_SIZE, 8,
            EGL_BLUE_SIZE, 8,
            EGL_ALPHA_SIZE, 8,
            EGL_NONE
        };
        EGLConfig config = nullptr;
        EGLint numConfigs = 0;
        if (!eglChooseConfig(display_, cfgAttribs, &config, 1, &numConfigs) || numConfigs < 1) {
            Detach();
            return false;
        }

        const EGLint ctxAttribs[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
        context_ = eglCreateContext(display_, config, EGL_NO_CONTEXT, ctxAttribs);
        if (context_ == EGL_NO_CONTEXT) {
            Detach();
            return false;
        }

        surface_ = eglCreateWindowSurface(display_, config,
                                          reinterpret_cast<EGLNativeWindowType>(nativeWin_), nullptr);
        if (surface_ == EGL_NO_SURFACE) {
            Detach();
            return false;
        }

        if (!eglMakeCurrent(display_, surface_, surface_, context_)) {
            Detach();
            return false;
        }

        eglSwapInterval(display_, 1);
        if (!InitShaders()) {
            Detach();
            return false;
        }
        glGenTextures(3, tex_);
        for (int i = 0; i < 3; ++i) {
            glBindTexture(GL_TEXTURE_2D, tex_[i]);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        }
        ready_ = true;
        loggedFirstFrame_ = false;
        ClearBlack();
        OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
            "GLES3 YUV renderer attached surface=%{public}llu (%{public}dx%{public}d)",
            static_cast<unsigned long long>(surfaceId), surfaceW_, surfaceH_);
        return true;
    }

    void Resize(int w, int h) {
        if (w <= 0 || h <= 0) return;
        surfaceW_ = w;
        surfaceH_ = h;
        if (nativeWin_) {
            OH_NativeWindow_NativeWindowHandleOpt(nativeWin_, SET_BUFFER_GEOMETRY, surfaceW_, surfaceH_);
        }
    }

    void SetCoverMode(bool cover) { coverMode_ = cover; }

    void ClearBlack() {
        if (!ready_) return;
        EGLint ew = surfaceW_, eh = surfaceH_;
        eglQuerySurface(display_, surface_, EGL_WIDTH, &ew);
        eglQuerySurface(display_, surface_, EGL_HEIGHT, &eh);
        glViewport(0, 0, ew > 0 ? ew : surfaceW_, eh > 0 ? eh : surfaceH_);
        glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        eglSwapBuffers(display_, surface_);
    }

    bool RenderFrame(WvVideoFrame& vf) {
        if (!ready_) return false;
        cdm::Buffer* fb = vf.FrameBuffer();
        cdm::Size sz = vf.Size();
        if (!fb || !fb->Data() || sz.width <= 0 || sz.height <= 0) return false;

        const uint8_t* base = fb->Data();
        const uint32_t fbSz = fb->Size();
        const uint32_t yOff = vf.PlaneOffset(cdm::kYPlane);
        const uint32_t uOff = vf.PlaneOffset(cdm::kUPlane);
        const uint32_t vOff = vf.PlaneOffset(cdm::kVPlane);
        const uint32_t yStr = vf.Stride(cdm::kYPlane);
        const uint32_t uStr = vf.Stride(cdm::kUPlane);
        const uint32_t vStr = vf.Stride(cdm::kVPlane);

        const int w = sz.width;
        const int h = sz.height;
        const int cw = (w + 1) / 2;
        const int ch = (h + 1) / 2;

        if (yOff + static_cast<uint32_t>(h - 1) * yStr + static_cast<uint32_t>(w) > fbSz ||
            uOff + static_cast<uint32_t>(ch - 1) * uStr + static_cast<uint32_t>(cw) > fbSz ||
            vOff + static_cast<uint32_t>(ch - 1) * vStr + static_cast<uint32_t>(cw) > fbSz) {
            return false;
        }

        EGLint ew = surfaceW_, eh = surfaceH_;
        eglQuerySurface(display_, surface_, EGL_WIDTH, &ew);
        eglQuerySurface(display_, surface_, EGL_HEIGHT, &eh);
        if (ew <= 0) ew = surfaceW_;
        if (eh <= 0) eh = surfaceH_;

        glViewport(0, 0, ew, eh);
        glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);

        bool realloc = (w != texW_ || h != texH_);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);

        auto uploadPlane = [&](int idx, GLuint texId, const uint8_t* ptr, int pw, int ph, uint32_t stride) {
            glActiveTexture(GL_TEXTURE0 + idx);
            glBindTexture(GL_TEXTURE_2D, texId);
            glPixelStorei(GL_UNPACK_ROW_LENGTH, static_cast<GLint>(stride));
            if (realloc) {
                glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, pw, ph, 0, GL_RED, GL_UNSIGNED_BYTE, ptr);
            } else {
                glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, pw, ph, GL_RED, GL_UNSIGNED_BYTE, ptr);
            }
        };

        uploadPlane(0, tex_[0], base + yOff, w, h, yStr);
        uploadPlane(1, tex_[1], base + uOff, cw, ch, uStr);
        uploadPlane(2, tex_[2], base + vOff, cw, ch, vStr);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
        texW_ = w;
        texH_ = h;

        // Compute aspect-correct NDC scale (fit or cover)
        float videoAsp = static_cast<float>(w) / static_cast<float>(h);
        float surfAsp = static_cast<float>(ew) / static_cast<float>(eh);
        float sx = 1.0f, sy = 1.0f;
        if (coverMode_) {
            if (surfAsp > videoAsp) sy = surfAsp / videoAsp;
            else sx = videoAsp / surfAsp;
        } else {
            if (surfAsp > videoAsp) sx = videoAsp / surfAsp;
            else sy = surfAsp / videoAsp;
        }
        if (!loggedFirstFrame_) {
            loggedFirstFrame_ = true;
            OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                "GLES3 first frame: video=%{public}dx%{public}d surf=%{public}dx%{public}d cover=%{public}d sx=%{public}.3f sy=%{public}.3f",
                w, h, ew, eh, coverMode_ ? 1 : 0, sx, sy);
        }

        const GLfloat verts[] = {
            -sx, -sy, 0.0f, 1.0f,
             sx, -sy, 1.0f, 1.0f,
            -sx,  sy, 0.0f, 0.0f,
             sx,  sy, 1.0f, 0.0f
        };

        glUseProgram(program_);
        glUniform1i(uTexY_, 0);
        glUniform1i(uTexU_, 1);
        glUniform1i(uTexV_, 2);

        glEnableVertexAttribArray(0);
        glEnableVertexAttribArray(1);
        glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), verts);
        glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(GLfloat), verts + 2);
        glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
        glDisableVertexAttribArray(0);
        glDisableVertexAttribArray(1);

        return eglSwapBuffers(display_, surface_) == EGL_TRUE;
    }

    void Detach() {
        ready_ = false;
        texW_ = 0;
        texH_ = 0;
        if (display_ != EGL_NO_DISPLAY) {
            if (context_ != EGL_NO_CONTEXT && surface_ != EGL_NO_SURFACE) {
                eglMakeCurrent(display_, surface_, surface_, context_);
                if (tex_[0]) {
                    glDeleteTextures(3, tex_);
                    tex_[0] = tex_[1] = tex_[2] = 0;
                }
                if (program_) {
                    glDeleteProgram(program_);
                    program_ = 0;
                }
            }
            eglMakeCurrent(display_, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            if (surface_ != EGL_NO_SURFACE) {
                eglDestroySurface(display_, surface_);
                surface_ = EGL_NO_SURFACE;
            }
            if (context_ != EGL_NO_CONTEXT) {
                eglDestroyContext(display_, context_);
                context_ = EGL_NO_CONTEXT;
            }
            eglTerminate(display_);
            display_ = EGL_NO_DISPLAY;
        }
        if (nativeWin_) {
            OH_NativeWindow_DestroyNativeWindow(nativeWin_);
            nativeWin_ = nullptr;
        }
    }

    bool IsReady() const { return ready_; }

private:
    bool InitShaders() {
        static const char* kVert = R"(#version 300 es
            layout(location = 0) in vec2 aPos;
            layout(location = 1) in vec2 aTex;
            out vec2 vTex;
            void main() {
                gl_Position = vec4(aPos, 0.0, 1.0);
                vTex = aTex;
            }
        )";
        // BT.709 limited-range YUV420 (I420) -> sRGB RGBA
        static const char* kFrag = R"(#version 300 es
            precision mediump float;
            in vec2 vTex;
            uniform sampler2D uTexY;
            uniform sampler2D uTexU;
            uniform sampler2D uTexV;
            out vec4 fragColor;
            void main() {
                float y = (texture(uTexY, vTex).r - 0.062745) * 1.164384;
                float u = texture(uTexU, vTex).r - 0.501961;
                float v = texture(uTexV, vTex).r - 0.501961;
                float r = y + 1.792741 * v;
                float g = y - 0.213249 * u - 0.532909 * v;
                float b = y + 2.112402 * u;
                fragColor = vec4(clamp(vec3(r, g, b), 0.0, 1.0), 1.0);
            }
        )";

        auto compile = [](GLenum type, const char* src) -> GLuint {
            GLuint s = glCreateShader(type);
            glShaderSource(s, 1, &src, nullptr);
            glCompileShader(s);
            GLint ok = 0;
            glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
            if (!ok) {
                char buf[256] = {};
                glGetShaderInfoLog(s, sizeof(buf) - 1, nullptr, buf);
                OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag, "Shader compile error: %{public}s", buf);
                glDeleteShader(s);
                return 0;
            }
            return s;
        };

        GLuint vs = compile(GL_VERTEX_SHADER, kVert);
        GLuint fs = compile(GL_FRAGMENT_SHADER, kFrag);
        if (!vs || !fs) {
            if (vs) glDeleteShader(vs);
            if (fs) glDeleteShader(fs);
            return false;
        }
        program_ = glCreateProgram();
        glAttachShader(program_, vs);
        glAttachShader(program_, fs);
        glLinkProgram(program_);
        glDeleteShader(vs);
        glDeleteShader(fs);

        GLint linked = 0;
        glGetProgramiv(program_, GL_LINK_STATUS, &linked);
        if (!linked) {
            glDeleteProgram(program_);
            program_ = 0;
            return false;
        }
        uTexY_ = glGetUniformLocation(program_, "uTexY");
        uTexU_ = glGetUniformLocation(program_, "uTexU");
        uTexV_ = glGetUniformLocation(program_, "uTexV");
        return true;
    }

    OHNativeWindow* nativeWin_ = nullptr;
    EGLDisplay display_ = EGL_NO_DISPLAY;
    EGLContext context_ = EGL_NO_CONTEXT;
    EGLSurface surface_ = EGL_NO_SURFACE;
    GLuint program_ = 0;
    GLuint tex_[3] = {0, 0, 0};
    GLint uTexY_ = -1;
    GLint uTexU_ = -1;
    GLint uTexV_ = -1;
    int surfaceW_ = 0;
    int surfaceH_ = 0;
    int texW_ = 0;
    int texH_ = 0;
    bool coverMode_ = false;
    bool ready_ = false;
    bool loggedFirstFrame_ = false;
};

}  // namespace wv_hmos
