//go:build windows && cgo

#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <wrl/client.h>
using Microsoft::WRL::ComPtr;

// A separate process owns the camera, so cancelling also stops a stalled driver.
// No camera DLL is required to start the GUI on a Windows N installation.
#define API(mod, name) auto name = reinterpret_cast<decltype(&::name)>(GetProcAddress(mod,#name)); if (!name) return 2
#define CHECK(expr) if (FAILED(expr)) return 1
static bool sendAll(const void *ptr, DWORD count) {
    HANDLE pipe = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetFileType(pipe) != FILE_TYPE_PIPE) return false;
    auto p = static_cast<const BYTE*>(ptr);
    while(count) {
        DWORD n = 0;
        if(!WriteFile(pipe,p,count,&n,nullptr) || !n) return false;
        p += n;
        count -= n;
    }
    return true;
}
static int stream(IMFMediaSource *source, IMFAttributes *cfg, HMODULE plat, HMODULE rw) {
    API(plat, MFCreateMediaType);
    API(rw, MFCreateSourceReaderFromMediaSource);
    ComPtr<IMFSourceReader> reader;
    CHECK(cfg->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE));
    CHECK(MFCreateSourceReaderFromMediaSource(source, cfg, &reader));
    const DWORD video = MF_SOURCE_READER_FIRST_VIDEO_STREAM;
    ComPtr<IMFMediaType> type;
    CHECK(MFCreateMediaType(&type));
    CHECK(type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video));
    CHECK(type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32));
    CHECK(reader->SetCurrentMediaType(video,nullptr,type.Get()));
    ULONGLONG next = 0;
    for (;;) {
        DWORD flags = 0;
        ComPtr<IMFSample> sample;
        CHECK(reader->ReadSample(video,0,nullptr,&flags,nullptr,&sample));
        if (flags & (MF_SOURCE_READERF_ENDOFSTREAM | MF_SOURCE_READERF_ERROR)) return 1;
        if (!sample || GetTickCount64() < next) continue;
        next = GetTickCount64() + 140;
        ComPtr<IMFMediaType> fmt;
        CHECK(reader->GetCurrentMediaType(video,&fmt));
        UINT64 size;
        CHECK(fmt->GetUINT64(MF_MT_FRAME_SIZE,&size));
        UINT32 width = UINT32(size >> 32), height = UINT32(size);
        if (!width || !height || width > 4096 || height > 4096 || width*height > 10000000) return 1;
        ComPtr<IMFMediaBuffer> buf;
        CHECK(sample->ConvertToContiguousBuffer(&buf));
        ComPtr<IMF2DBuffer> two;
        BYTE *row;
        LONG pitch;
        bool use2D = SUCCEEDED(buf.As(&two));
        if (use2D) {
            CHECK(two->Lock2D(&row, &pitch));
        } else {
            UINT32 stride;
            pitch = SUCCEEDED(fmt->GetUINT32(MF_MT_DEFAULT_STRIDE,&stride)) ? LONG(stride) : LONG(width*4);
            DWORD used;
            CHECK(buf->Lock(&row,nullptr,&used));
            if (pitch < -65536 || pitch > 65536 || used < DWORD(abs(pitch))*height) {buf->Unlock(); return 1;}
            if (pitch < 0) row += (-pitch)*(height-1);
        }
        BYTE *gray = static_cast<BYTE*>(CoTaskMemAlloc(width*height));
        bool ok = gray && (pitch >= LONG(width*4) || pitch <= -LONG(width*4));
        if (ok) {
            for (UINT32 y=0; y<height; y++) {
                BYTE *pixel = row + INT64(y)*pitch;
                for (UINT32 x=0; x<width; x++,pixel+=4)
                    gray[y*width+x] = BYTE((pixel[0]*29 + pixel[1]*150 + pixel[2]*77) >> 8);
            }
        }
        if(use2D) two->Unlock2D(); else buf->Unlock();
        ok = ok && sendAll(&width,4) && sendAll(&height,4) && sendAll(gray,width*height);
        CoTaskMemFree(gray);
        if (!ok) return 1;
    }
}
static int acquire(HMODULE mf, HMODULE plat, HMODULE rw, int index) {
    API(plat, MFCreateAttributes);
    API(mf, MFEnumDeviceSources);
    ComPtr<IMFAttributes> attr;
    CHECK(MFCreateAttributes(&attr,1));
    CHECK(attr->SetGUID(MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID));
    IMFActivate **cams = nullptr;
    UINT32 count = 0;
    CHECK(MFEnumDeviceSources(attr.Get(),&cams,&count));
    int result = 1;
    if (index == -1 && count <= 64) {
        // Enumerating the sources does not activate any of the cameras.
        bool ok = sendAll(&count, sizeof(count));
        for (UINT32 i=0; ok && i<count; ++i) {
            WCHAR name[256] = {};
            UINT32 len = 0;
            if (FAILED(cams[i]->GetString(MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, name, 256, &len)) || len >= 256)
                len = 0;
            ok = sendAll(&len, sizeof(len)) && sendAll(name, len*sizeof(WCHAR));
        }
        result = ok ? 0 : 1;
    } else if (index >= 0 && UINT32(index) < count) {
        ComPtr<IMFMediaSource> src;
        if(SUCCEEDED(cams[index]->ActivateObject(IID_PPV_ARGS(&src)))) {
            attr->DeleteAllItems();
            result = stream(src.Get(),attr.Get(),plat,rw);
            src->Shutdown();
            cams[index]->ShutdownObject();
        }
    }
    for(UINT32 i=0; i<count; ++i) cams[i]->Release();
    CoTaskMemFree(cams);
    return result;
}
extern "C" int mpCamera(int index) {
    HMODULE mf=LoadLibraryExW(L"mf.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE plat=LoadLibraryExW(L"mfplat.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE rw=LoadLibraryExW(L"mfreadwrite.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!mf || !plat || !rw) return 2;
    API(plat, MFStartup);
    API(plat, MFShutdown);
    CHECK(CoInitializeEx(nullptr,COINIT_MULTITHREADED));
    CHECK(MFStartup(MF_VERSION,MFSTARTUP_FULL));
    int result=acquire(mf,plat,rw,index);
    MFShutdown();
    CoUninitialize();
    return result;
}
