import { useEffect, useState, useRef } from "react";
import { appopsClient } from "@/api/appopsClient";
import { AIChatMessage } from "@/types/ai";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Sparkles, Send, User, Brain, Info, Zap, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";
import { RiskBadge } from "@/components/RiskBadge";
import { PolicyBadge } from "@/components/PolicyAction";
import { getAiChatSuggestedActionNotice } from "@/lib/aiChatView";
import { formatOperatorError } from "@/lib/operatorError";
import { Link } from "react-router-dom";

const AIChat = () => {
  const [messages, setMessages] = useState<AIChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [isTyping, setIsTyping] = useState(false);
  const [error, setError] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    appopsClient.getAIChatHistory().then(setMessages).catch(err => setError(formatOperatorError(err, "Gespreksgeschiedenis laden mislukt.")));
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, isTyping]);

  const handleSend = async () => {
    if (!input.trim() || isTyping) return;
    setError("");
    
    const userMsg: AIChatMessage = {
      id: Date.now().toString(),
      role: 'user',
      content: input,
      timestamp: new Date().toISOString()
    };
    
    setMessages(prev => [...prev, userMsg]);
    setInput("");
    setIsTyping(true);
    
    try {
      const response = await appopsClient.sendAIChatMessage(userMsg.content);
      setMessages(prev => [...prev, response]);
    } catch (err) {
      setError(formatOperatorError(err, "AI-antwoord ophalen mislukt. Controleer de ModelForge-configuratie."));
      setInput(userMsg.content);
      setMessages(prev => prev.filter(message => message.id !== userMsg.id));
    } finally {
      setIsTyping(false);
    }
  };

  return (
    <div className="mx-auto flex h-[calc(100vh-120px)] w-full max-w-[96rem] flex-col">
      <div className="app-page-header mb-5">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Evidence-only advisory</p>
          <h2 className="flex items-center gap-2">
            <Brain className="w-6 h-6 text-blue-500" /> AI Analyst Chat
          </h2>
          <p className="mt-1 text-sm text-slate-500">ModelForge-advies met broncontext over je homelabstatus.</p>
        </div>
        <div className="metric-capsule text-slate-400">
          Read-only advisory
        </div>
      </div>

      <div ref={scrollRef} className="flex-1 overflow-y-auto space-y-6 pr-4 scrollbar-hide">
        {messages.map(msg => (
          <div key={msg.id} className={cn(
            "flex gap-4 animate-in fade-in slide-in-from-bottom-2 duration-300",
            msg.role === 'user' ? "flex-row-reverse" : "flex-row"
          )}>
            <div className={cn(
              "w-8 h-8 rounded-full flex items-center justify-center shrink-0",
              msg.role === 'user' ? "bg-slate-800 text-slate-400" : "bg-blue-600 text-white"
            )}>
              {msg.role === 'user' ? <User className="w-4 h-4" /> : <Sparkles className="w-4 h-4" />}
            </div>
            
            <div className={cn(
              "max-w-[min(80%,52rem)] space-y-4",
              msg.role === 'user' ? "items-end" : "items-start"
            )}>
              <div className={cn(
                "rounded-md p-4 text-sm leading-relaxed",
                msg.role === 'user' ? "border border-slate-700 bg-slate-900 text-slate-200" : "border-l-2 border-blue-500 bg-slate-900/50 text-slate-200"
              )}>
                {msg.content}
              </div>

              {msg.metadata && (
                <div className="grid grid-cols-1 gap-3 animate-in zoom-in-95 duration-500 delay-200">
                  {msg.metadata.model && <p className="break-words text-xs text-slate-500">ModelForge · {msg.metadata.model} · revisie {msg.metadata.modelRevision}{msg.metadata.contextTruncated ? " · Context gedeeltelijk" : ""}</p>}
                  {msg.metadata.evidence && (
                    <div className="p-3 rounded-lg bg-blue-600/5 border border-blue-500/10">
                      <p className="text-[10px] font-bold text-blue-500 uppercase mb-1 flex items-center gap-1">
                        <Info className="w-3 h-3" /> Evidence
                      </p>
                      <p className="text-xs text-slate-400 italic">{msg.metadata.evidence}</p>
                    </div>
                  )}
                  
                  <div className="flex flex-wrap gap-3">
                    {msg.metadata.risk && (
                      <div className="space-y-1">
                        <p className="text-[9px] font-bold text-slate-500 uppercase">Risk</p>
                        <RiskBadge level={msg.metadata.risk} />
                      </div>
                    )}
                    {msg.metadata.policyResult && (
                      <div className="space-y-1">
                        <p className="text-[9px] font-bold text-slate-500 uppercase">Policy</p>
                        <PolicyBadge decision={msg.metadata.policyResult} />
                      </div>
                    )}
                  </div>

                  {msg.metadata.suggestedActions && (
                    <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950 p-3">
                      {(() => {
                        const notice = getAiChatSuggestedActionNotice(msg.metadata.suggestedActions);
                        return (
                          <>
                            <p className="flex items-center gap-1 text-[9px] font-bold uppercase text-slate-500">
                              <ShieldCheck className="h-3 w-3 text-emerald-500" /> {notice.title}
                            </p>
                            <p className="text-xs text-slate-400">{notice.description}</p>
                            <div className="flex flex-wrap gap-2">
                              {notice.items.map(action => (
                                <span key={action} className="rounded border border-slate-800 bg-slate-900 px-2 py-1 text-[10px] font-bold text-slate-400">
                                  {action}
                                </span>
                              ))}
                            </div>
                          </>
                        );
                      })()}
                    </div>
                  )}

                  {msg.metadata.nextStep && (
                    <div className="p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/10 flex items-center gap-3">
                      <Zap className="w-4 h-4 text-emerald-500" />
                      <p className="text-xs text-slate-300">{msg.metadata.nextStep}</p>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        ))}
        {isTyping && (
          <div className="flex gap-4 animate-pulse">
            <div className="w-8 h-8 rounded-full bg-blue-600/20 flex items-center justify-center">
              <Sparkles className="w-4 h-4 text-blue-500" />
            </div>
            <div className="h-10 w-24 rounded-md border border-slate-800 border-l-blue-500 bg-slate-900/50 p-4" />
          </div>
        )}
      </div>

      {error && <div role="alert" className="mt-3 rounded-md border border-rose-500/20 bg-rose-500/5 p-3 text-sm text-rose-200">{error} <Link to="/settings?tab=ai" className="ml-1 underline">AI-instellingen</Link></div>}

      <div className="signal-rail relative mt-5 rounded-md border border-slate-700 bg-slate-900 p-2 pl-3">
        <div className="flex items-center">
          <Input 
            value={input}
            maxLength={2048}
            disabled={isTyping}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSend()}
            placeholder="Stel een vraag over je homelab..." 
            className="flex-1 bg-transparent border-none text-slate-200 placeholder:text-slate-600 focus-visible:ring-0 h-12"
          />
          <Button onClick={handleSend} disabled={isTyping} size="icon" aria-label="Bericht versturen" title="Versturen">
            <Send className="w-4 h-4" />
          </Button>
        </div>
      </div>
    </div>
  );
};

export default AIChat;
