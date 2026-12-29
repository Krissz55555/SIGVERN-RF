#include "learned_shadow_engine.h"
#include <cmath>
namespace learned_shadow {
namespace { constexpr uint8_t Missing=255,Exact=1,Contradicted=2,Partial=4,Conflict=8; }
const char* decisionName(Decision d){
  switch(d){case Decision::MATCH:return "MATCH";case Decision::AMBIGUOUS:return "AMBIGUOUS";
    case Decision::UNKNOWN:return "UNKNOWN";default:return "INSUFFICIENT_EVIDENCE";}
}
uint32_t Engine::magnitude(uint16_t i)const{return raw[i]<0?uint32_t(-int32_t(raw[i])):uint32_t(raw[i]);}
void Engine::fail(Failure f){output.failure=f;output.decision=Decision::INSUFFICIENT_EVIDENCE;output.matched=Missing;output.profiles=0;state=DONE;}
bool Engine::ready()const{return state==READY;}
bool Engine::complete()const{return state==DONE;}
void Engine::begin(const Library& l){
  library=l;output.decision=Decision::INSUFFICIENT_EVIDENCE;output.matched=Missing;
  output.failure=Failure::NONE;output.work=output.comparisons=0;output.candidates=0;
  output.profiles=l.profileCount;index=0;state=INIT;
  if(l.profileCount>MaxProfiles||l.modeCount>MaxModes||l.templateCount>MaxTemplates||l.symbolCount>MaxSymbols||
    (l.profileCount&&!l.profiles)||(l.modeCount&&!l.modes)||(l.templateCount&&!l.templates)||(l.symbolCount&&!l.symbols)||
    (!l.profileCount&&(l.modeCount||l.templateCount||l.symbolCount)))fail(Failure::MODEL);
}
bool Engine::packet(uint16_t n){
  if(state!=READY)return false;
  if(n>MaxRaw){fail(Failure::LIMIT);return false;}
  count=n;received=0;invalidPacket=false;state=RECEIVE;return true;
}
bool Engine::append(const int16_t* p,unsigned n){
  if(state!=RECEIVE||!p||n>32||received+n>count){fail(Failure::INPUT_INVALID);return false;}
  for(unsigned i=0;i<n;++i){raw[received++]=p[i];invalidPacket|=p[i]==0;}
  return true;
}
bool Engine::finishPacket(){
  if(state!=RECEIVE||received!=count){fail(Failure::INPUT_INVALID);return false;}
  if(invalidPacket||count<2){state=READY;return true;} // same as rejected/no-symbol offline packet
  index=0;boundary[count]=1;state=ORDER;return true;
}
bool Engine::finishPress(){if(state!=READY)return false;aggregateIndex=0;matches=weak=0;state=AGGREGATE;return true;}
bool Engine::distinctive(const Template& t)const{
  const unsigned others=((1U<<library.profileCount)-1U)^(1U<<t.profile);
  return others!=0&&t.contrastCount!=0&&t.provenMask==others;
}
void Engine::nextPhase(){
  if(pairPhase==0){pairPhase=1;pairIndex=0;alphabetCount=0;pairs=(frameEnd-frameBegin-1)/2;state=ALPHABET;}
  else state=FRAMES;
}
void Engine::step(unsigned operations){
  for(unsigned i=0;i<operations&&state!=DONE&&state!=READY&&state!=RECEIVE;++i){
    if(++output.work>MaxWork){fail(Failure::LIMIT);return;}unit();
  }
}
void Engine::unit(){
  switch(state){
  case INIT:
    if(index<MaxTemplates){flags[index]=0;if(index<MaxProfiles){profileStates[index]=shared[index]=0;output.profile[index]=Decision::INSUFFICIENT_EVIDENCE;}++index;return;}
    index=0;state=MODES;return;
  case MODES:
    if(index==library.modeCount){index=0;state=TEMPLATES;return;}
    {const auto& m=library.modes[index++];
      if((m.polarity!=1&&m.polarity!=-1)||!std::isfinite(m.minimumMean)||!std::isfinite(m.maximumMean)||m.minimumMean<=0||m.minimumMean>m.maximumMean||m.maximumMean>10000000)fail(Failure::MODEL);}
    return;
  case TEMPLATES:
    if(index==library.templateCount){index=0;state=SYMBOLS;return;}
    {const auto& t=library.templates[index++];
      if(t.profile>=library.profileCount||t.phase>1||(t.polarity!=1&&t.polarity!=-1)||t.length>256||t.begin>=t.end||t.end>t.length||t.end-t.begin<8||
         uint32_t(t.offset)+t.end-t.begin>library.symbolCount||t.contrastCount!=library.profileCount-1||
         library.profiles[t.profile].independentPresses<3||library.profiles[t.profile].independentPresses>32){fail(Failure::MODEL);return;}
      const unsigned others=((1U<<library.profileCount)-1U)^(1U<<t.profile);
      if(t.provenMask&~others)fail(Failure::MODEL);}
    return;
  case SYMBOLS:
    if(index==library.symbolCount){state=READY;return;}
    {const auto& s=library.symbols[index++];if(s.first>=library.modeCount||s.second>=library.modeCount||library.modes[s.first].polarity==library.modes[s.second].polarity)fail(Failure::MODEL);}
    return;
  case ORDER:
    if(index==count){width=1;left=0;source=0;li=ri=dest=0;state=MERGE;return;}
    order[0][index]=index;token[index]=Missing;boundary[index]=0;++index;return;
  case MERGE:
    if(width>=count){median=uint16_t(magnitude(order[source][(count-1)/2]));index=0;classCount=0;current=Missing;polarityPass=0;state=CLASSES;return;}
    if(left>=count){source=1-source;width*=2;left=0;li=ri=dest=0;return;}
    if(dest==0){middle=left+width<count?left+width:count;end=left+2*width<count?left+2*width:count;li=left;ri=middle;dest=left;}
    if(dest==end){left=end;dest=0;return;}
    {bool takeLeft=ri==end;
      if(li<middle&&ri<end){const auto a=order[source][li],b=order[source][ri];const auto x=magnitude(a),y=magnitude(b);takeLeft=x<y||(x==y&&a<b);}
      if(li==middle)takeLeft=false;
      order[1-source][dest++]=order[source][takeLeft?li++:ri++];}
    return;
  case CLASSES:
    if(index==count){if(!polarityPass){polarityPass=1;index=0;current=Missing;return;}index=0;mapIndex=0;mapMatches=0;state=MAP;return;}
    {const auto pos=order[source][index++];const int8_t sign=raw[pos]<0?-1:1;if(sign!=(polarityPass?1:-1))return;
      const auto x=magnitude(pos);
      if(current==Missing||x*4U>uint32_t(classes[current].minimum)*5U){
        if(classCount==MaxClasses){fail(Failure::LIMIT);return;}
        current=classCount++;auto& c=classes[current];c.minimum=uint16_t(x);c.sum=0;c.count=0;c.polarity=sign;c.mapped=Missing;
      }
      auto& c=classes[current];c.sum+=x;++c.count;token[pos]=current;}
    return;
  case MAP:
    if(index==classCount){index=0;boundary[0]=1;state=BOUNDARIES;return;}
    if(mapIndex==library.modeCount){classes[index].mapped=mapMatches==1?mapChoice:Missing;++index;mapIndex=mapMatches=0;return;}
    {const auto& c=classes[index];const auto& m=library.modes[mapIndex];const double mean=double(c.sum)/c.count;
      if(c.polarity==m.polarity&&mean>=m.minimumMean/1.2&&mean<=m.maximumMean*1.2){++mapMatches;mapChoice=mapIndex;}++mapIndex;}
    return;
  case BOUNDARIES:
    if(index==count){cursor=1;previous=0;frames=0;state=FRAMES;return;}
    if(magnitude(index)>uint32_t(median)*3U){boundary[index]=boundary[index+1]=1;}
    if(index&&((raw[index]<0)==(raw[index-1]<0)))boundary[index]=1;
    ++index;return;
  case FRAMES:
    if(cursor>count){state=READY;return;}
    if(!boundary[cursor]){++cursor;return;}
    {const auto a=previous,b=cursor;previous=cursor++;
      if(b-a<2)return;
      if(++frames>MaxFrames){fail(Failure::LIMIT);return;}
      frameBegin=a;frameEnd=b;pairPhase=0;pairIndex=0;alphabetCount=0;pairs=(b-a)/2;state=ALPHABET;}
    return;
  case ALPHABET:
    if(pairIndex==pairs){
      if(pairs<8||alphabetCount<2||pairs<2*alphabetCount){nextPhase();return;}
      if(pairs>256||output.candidates==MaxCandidates){fail(Failure::LIMIT);return;}
      ++output.candidates;templateIndex=0;state=SELECT;return;
    }
    {const auto pos=frameBegin+pairPhase+2*pairIndex++;
      if(token[pos]==Missing||token[pos+1]==Missing||((raw[pos]<0)==(raw[pos+1]<0))){nextPhase();return;}
      const uint16_t key=(uint16_t(token[pos])<<8)|token[pos+1];
      for(unsigned i=0;i<alphabetCount;++i)if(alphabet[i]==key)return;
      if(alphabetCount==8){nextPhase();return;}alphabet[alphabetCount++]=key;}
    return;
  case SELECT:
    if(templateIndex==library.templateCount){nextPhase();return;}
    {const auto& t=library.templates[templateIndex];const unsigned lo=pairs<t.length?pairs:t.length,hi=pairs>t.length?pairs:t.length;
      const unsigned delta=hi-lo;
      if(t.phase!=pairPhase||t.polarity!=(raw[frameBegin+pairPhase]<0?-1:1)||delta>8||lo*4<hi*3){++templateIndex;return;}
      known=missing=differences=0;symbolIndex=t.begin;state=COMPARE;}
    return;
  case COMPARE:
    {const auto& t=library.templates[templateIndex];
      if(symbolIndex==t.end){
        const bool covered=uint32_t(known)*4>=uint32_t(t.end-t.begin)*3;
        if(!missing&&!differences)flags[templateIndex]|=Exact;
        else if(covered)flags[templateIndex]|=differences?Contradicted:Partial;
        ++templateIndex;state=SELECT;return;
      }
      if(++output.comparisons>MaxComparisons){fail(Failure::LIMIT);return;}
      const int offset=t.rightAnchor?int(t.length)-int(pairs):0;
      const int at=int(symbolIndex)-offset;const auto expected=library.symbols[t.offset+symbolIndex-t.begin];++symbolIndex;
      if(at<0||at>=pairs){++missing;return;}
      const auto pos=frameBegin+pairPhase+2*at;
      const auto a=classes[token[pos]].mapped,b=classes[token[pos+1]].mapped;
      if(a==Missing||b==Missing){++missing;return;}
      ++known;if(a!=expected.first||b!=expected.second)++differences;}
    return;
  case AGGREGATE:
    if(aggregateIndex==library.templateCount){aggregateIndex=0;state=DECIDE;return;}
    {const auto& t=library.templates[aggregateIndex];const unsigned f=flags[aggregateIndex++];
      const uint8_t status=(f&Exact)&&(f&Contradicted)?Conflict:f&Exact?Exact:f&Partial?Partial:f&Contradicted?Contradicted:0;
      if(distinctive(t))profileStates[t.profile]|=status;else if(status==Exact)shared[t.profile]=1;}
    return;
  case DECIDE:
    if(aggregateIndex==library.profileCount){
      if(matches>1){output.decision=Decision::AMBIGUOUS;output.matched=Missing;}
      else if(output.decision==Decision::AMBIGUOUS)output.matched=Missing;
      else if(matches==1)output.decision=Decision::MATCH;
      else if(weak>1)output.decision=Decision::AMBIGUOUS;
      else {output.decision=Decision::INSUFFICIENT_EVIDENCE;for(unsigned i=0;i<library.profileCount;++i)if(output.profile[i]==Decision::UNKNOWN)output.decision=Decision::UNKNOWN;}
      if(!output.candidates){output.decision=Decision::INSUFFICIENT_EVIDENCE;output.matched=Missing;output.profiles=0;}state=DONE;return;
    }
    {const auto p=aggregateIndex++;const auto f=profileStates[p];Decision d=Decision::INSUFFICIENT_EVIDENCE;
      if((f&(Conflict|Partial))||((f&Exact)&&(f&Contradicted))){d=Decision::AMBIGUOUS;output.decision=d;}
      else if(f&Exact){d=Decision::MATCH;++matches;output.matched=p;}
      else if(f&Contradicted)d=Decision::UNKNOWN;
      output.profile[p]=d;if(shared[p])++weak;}
    return;
  default:return;
  }
}
}
