// EventLogTimeAnalyzer.cpp - read-only Windows 10 EVTX correlation analyzer
// Build: cl /std:c++17 /EHsc /W4 /DUNICODE /D_UNICODE EventLogTimeAnalyzer.cpp /link wevtapi.lib
// Usage: EventLogTimeAnalyzer.exe Security.evtx System.evtx [report.csv]
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winevt.h>
#include <string>
#include <vector>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <sstream>
#pragma comment(lib, "wevtapi.lib")

struct Ev {
    std::wstring channel, timestamp, prevText, newText;
    unsigned long long rid=0;
    unsigned id=0;
    FILETIME time{}, prev{}, next{};
    bool hasTime=false, hasPrev=false, hasNext=false;
};
struct Finding {
    std::wstring level, channel, timestamp, previousRecordTime;
    std::wstring previousClockTime, newClockTime, backwardDuration, kind, detail;
    unsigned long long rid=0;
    unsigned id=0;
};
static std::wstring Element(const std::wstring& x,const std::wstring& tag) {
    size_t p=x.find(L"<"+tag); if(p==x.npos) return L"";
    p=x.find(L'>',p); if(p==x.npos) return L"";
    size_t e=x.find(L"</"+tag+L">",p); if(e==x.npos) return L"";
    return x.substr(p+1,e-p-1);
}
static std::wstring Attr(const std::wstring& x,const std::wstring& tag,const std::wstring& a) {
    size_t p=x.find(L"<"+tag); if(p==x.npos) return L"";
    size_t e=x.find(L'>',p); if(e==x.npos) return L"";
    std::wstring h=x.substr(p,e-p), k=a+L"=\"";
    p=h.find(k); if(p==h.npos) return L"";
    p+=k.size(); e=h.find(L'"',p); return e==h.npos?L"":h.substr(p,e-p);
}
static std::wstring Data(const std::wstring& x,const std::wstring& name) {
    size_t p=x.find(L"Name=\""+name+L"\""); if(p==x.npos) return L"";
    p=x.find(L'>',p); if(p==x.npos) return L"";
    size_t e=x.find(L"</Data>",p); return e==x.npos?L"":x.substr(p+1,e-p-1);
}
static bool Iso(const std::wstring& s,FILETIME& ft) {
    int y=0,m=0,d=0,h=0,n=0,sec=0;
    if(swscanf_s(s.c_str(),L"%4d-%2d-%2dT%2d:%2d:%2d",&y,&m,&d,&h,&n,&sec)!=6) return false;
    SYSTEMTIME st{}; st.wYear=(WORD)y; st.wMonth=(WORD)m; st.wDay=(WORD)d;
    st.wHour=(WORD)h; st.wMinute=(WORD)n; st.wSecond=(WORD)sec;
    if(!SystemTimeToFileTime(&st,&ft)) return false;
    // Preserve up to seven fractional digits (100 ns precision) when present.
    size_t dot=s.find(L'.');
    if(dot!=s.npos) {
        unsigned long long frac=0; size_t digits=0;
        for(size_t i=dot+1;i<s.size()&&digits<7&&s[i]>=L'0'&&s[i]<=L'9';++i,++digits)
            frac=frac*10+static_cast<unsigned>(s[i]-L'0');
        while(digits++<7) frac*=10;
        ULARGE_INTEGER u{}; u.LowPart=ft.dwLowDateTime; u.HighPart=ft.dwHighDateTime;
        u.QuadPart+=frac; ft.dwLowDateTime=u.LowPart; ft.dwHighDateTime=u.HighPart;
    }
    return true;
}
static unsigned long long Ticks(const FILETIME& f) {
    ULARGE_INTEGER u{}; u.LowPart=f.dwLowDateTime; u.HighPart=f.dwHighDateTime; return u.QuadPart;
}
static std::wstring Duration(unsigned long long ticks) {
    // FILETIME units are 100 ns. Report elapsed time as days HH:MM:SS.mmm.
    const unsigned long long ms=ticks/10000ULL;
    const unsigned long long days=ms/86400000ULL;
    const unsigned long long hours=(ms/3600000ULL)%24ULL;
    const unsigned long long minutes=(ms/60000ULL)%60ULL;
    const unsigned long long seconds=(ms/1000ULL)%60ULL;
    const unsigned long long millis=ms%1000ULL;
    std::wostringstream out;
    if(days) out<<days<<L"d ";
    out<<std::setfill(L'0')<<std::setw(2)<<hours<<L":"
       <<std::setw(2)<<minutes<<L":"<<std::setw(2)<<seconds
       <<L"."<<std::setw(3)<<millis;
    return out.str();
}
static bool Xml(EVT_HANDLE h,std::wstring& s) {
    DWORD n=0,p=0; EvtRender(nullptr,h,EvtRenderEventXml,0,nullptr,&n,&p);
    if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER || !n) return false;
    std::vector<wchar_t> b(n/sizeof(wchar_t)+1);
    if(!EvtRender(nullptr,h,EvtRenderEventXml,n,b.data(),&n,&p)) return false;
    s.assign(b.data()); return true;
}
static bool Load(const std::wstring& path,const std::wstring& channel,std::vector<Ev>& v) {
    EVT_HANDLE q=EvtQuery(nullptr,path.c_str(),nullptr,EvtQueryFilePath|EvtQueryForwardDirection);
    if(!q) { std::wcerr<<L"EvtQuery failed: "<<path<<L" error="<<GetLastError()<<L"\n"; return false; }
    EVT_HANDLE batch[32]{}; DWORD got=0;
    while(EvtNext(q,32,batch,INFINITE,0,&got)) {
        for(DWORD i=0;i<got;i++) {
            std::wstring x;
            if(Xml(batch[i],x)) {
                Ev e; e.channel=channel;
                auto r=Element(x,L"EventRecordID"), id=Element(x,L"EventID");
                if(!r.empty()) e.rid=_wcstoui64(r.c_str(),nullptr,10);
                if(!id.empty()) e.id=(unsigned)_wtoi(id.c_str());
                e.timestamp=Attr(x,L"TimeCreated",L"SystemTime"); e.hasTime=Iso(e.timestamp,e.time);
                e.prevText=Data(x,L"PreviousTime"); e.newText=Data(x,L"NewTime");
                e.hasPrev=Iso(e.prevText,e.prev); e.hasNext=Iso(e.newText,e.next);
                v.push_back(std::move(e));
            }
            EvtClose(batch[i]);
        }
    }
    DWORD er=GetLastError(); if(er!=ERROR_NO_MORE_ITEMS && er!=ERROR_SUCCESS)
        std::wcerr<<L"EvtNext warning "<<er<<L" in "<<path<<L"\n";
    EvtClose(q);
    std::sort(v.begin(),v.end(),[](const Ev&a,const Ev&b){return a.rid<b.rid;});
    return true;
}
static std::wstring Csv(const std::wstring& s) {
    std::wstring z=L"\""; for(wchar_t c:s) { if(c==L'"') z+=L"\"\""; else if(c==L'\r'||c==L'\n') z+=L' '; else z+=c; } return z+L"\"";
}
static void Add(std::vector<Finding>& f,const Ev&e,const std::wstring& lev,
                const std::wstring& kind,const std::wstring& detail,
                const std::wstring& previousRecordTime=L"",
                const std::wstring& previousClockTime=L"",
                const std::wstring& newClockTime=L"",
                const std::wstring& backwardDuration=L"") {
    f.push_back({lev,e.channel,e.timestamp,previousRecordTime,
                 previousClockTime,newClockTime,backwardDuration,
                 kind,detail,e.rid,e.id});
}
static void CheckOrder(const std::vector<Ev>& v,std::vector<Finding>& f) {
    const unsigned long long tol=2ULL*10000000ULL; // two-second tolerance
    for(size_t i=1;i<v.size();++i) if(v[i-1].hasTime&&v[i].hasTime&&v[i].rid>v[i-1].rid) {
        auto a=Ticks(v[i-1].time),b=Ticks(v[i].time);
        if(b+tol<a) {
            const auto delta=a-b;
            Add(f,v[i],L"HIGH",L"Record-order timestamp reversal",
                L"Previous RecordID="+std::to_wstring(v[i-1].rid)+L"; previous record time="+
                v[i-1].timestamp+L"; current record time="+v[i].timestamp+
                L"; backward duration="+Duration(delta)+L".",
                v[i-1].timestamp,L"",L"",Duration(delta));
        }
    }
}
int wmain(int argc,wchar_t* argv[]) {
    if(argc<3||argc>4) {
        std::wcout<<L"Usage: EventLogTimeAnalyzer.exe Security.evtx System.evtx [report.csv]\n"; return 2;
    }
    std::vector<Ev> sec,sys; if(!Load(argv[1],L"Security",sec)||!Load(argv[2],L"System",sys)) return 1;
    std::vector<Finding> f; CheckOrder(sec,f); CheckOrder(sys,f);
    size_t back=0,forward=0,unparsed=0;
    for(const auto&e:sec) if(e.id==4616) {
        if(!e.hasPrev||!e.hasNext) { ++unparsed; Add(f,e,L"REVIEW",L"4616 fields not parsed",L"Could not parse PreviousTime/NewTime; inspect event XML."); continue; }
        auto a=Ticks(e.prev),b=Ticks(e.next);
        if(b<a) { ++back; Add(f,e,L"HIGH",L"4616 clock moved backward",
            L"Event record time="+e.timestamp+L"; PreviousTime="+e.prevText+
            L"; NewTime="+e.newText+L"; backward duration="+Duration(a-b)+L".",
            L"",e.prevText,e.newText,Duration(a-b)); }
        else if(b>a) { ++forward; Add(f,e,L"INFO",L"4616 clock moved forward",
            L"PreviousTime="+e.prevText+L"; NewTime="+e.newText+L"."); }
        else Add(f,e,L"REVIEW",L"4616 unchanged time fields",L"PreviousTime equals NewTime; inspect raw event.");
    }
    // Corroborating System Kernel-General event ID 1 markers.
    for(const auto&e:sys) if(e.id==1)
        Add(f,e,L"INFO",L"System Kernel-General event 1",L"Potential clock-change corroboration; inspect OldTime/NewTime payload.");
    // Cross-channel interval heuristic. RecordIDs are channel-local and are not compared.
    for(const auto&s:sec) if(s.id==4616&&s.hasPrev&&s.hasNext&&Ticks(s.next)<Ticks(s.prev)) {
        auto correlate=[&](const std::vector<Ev>& v) {
            for(const auto&e:v) if(e.hasTime&&Ticks(e.time)>=Ticks(s.next)&&Ticks(e.time)<=Ticks(s.prev))
                Add(f,e,L"REVIEW",L"Timestamp inside backward-adjustment interval",
                    L"Associated with Security 4616 RecordID="+std::to_wstring(s.rid)+
                    L" (PreviousTime="+s.prevText+L", NewTime="+s.newText+
                    L"). Interval membership is a heuristic, not proof of event-generation time.");
        };
        correlate(sec); correlate(sys);
    }
    std::wstring report=argc==4?argv[3]:L"EventLogTimeAnalyzer-report.csv";
    std::wofstream o(report,std::ios::trunc);
    if(!o) { std::wcerr<<L"Cannot create report: "<<report<<L"\n"; return 1; }
    o<<L"Severity,Channel,EventRecordID,EventID,EventRecordTime,PreviousRecordTime,"
        L"PreviousClockTime,NewClockTime,BackwardDuration,Finding,Details\r\n";
    for(const auto&x:f) o<<Csv(x.level)<<L","<<Csv(x.channel)<<L","<<x.rid<<L","<<x.id<<L","
        <<Csv(x.timestamp)<<L","<<Csv(x.previousRecordTime)<<L","
        <<Csv(x.previousClockTime)<<L","<<Csv(x.newClockTime)<<L","
        <<Csv(x.backwardDuration)<<L","<<Csv(x.kind)<<L","<<Csv(x.detail)<<L"\r\n";
    o.close();
    std::wcout<<L"Security events: "<<sec.size()<<L"\nSystem events: "<<sys.size()
        <<L"\n4616 backward changes: "<<back<<L"\n4616 forward changes: "<<forward
        <<L"\n4616 unparsed: "<<unparsed<<L"\nFindings: "<<f.size()
        <<L"\nReport: "<<report<<L"\nRead-only analysis complete; input EVTX files were not modified.\n";
    return 0;
}