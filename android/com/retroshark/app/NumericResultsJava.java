package com.retroshark.app;

import java.io.*;
import java.util.*;

/** Disk-backed typed results. Only one small record page is cached on the Java heap. */
class NumericResultsJava {
    static File directory;
    static final int RECORD=25, HEADER=29, CACHE=25*256;
    final File file,index;
    final long count,groupCount;final int types;
    final long read,skipped;
    final LongBitSet unavailable=new LongBitSet();
    private long cacheAt=-1;private byte[] cache=new byte[0];private RandomAccessFile reader;
    static IOException invalid(String text){return new IOException(text);}
    static long little(InputStream in,int size)throws IOException{long n=0;for(int i=0;i<size;i++){int b=in.read();if(b<0)throw new EOFException("Incomplete result stream");n|=(long)b<<(8*i);}return n;}
    static void little(OutputStream out,long n,int size)throws IOException{for(int i=0;i<size;i++)out.write((int)(n>>>(8*i))&255);}
    static long number(byte[] data,int at,int size){long n=0;for(int i=0;i<size;i++)n|=(long)(data[at+i]&255)<<(i*8);return n;}
    static final class Builder implements Closeable {
        final File file,index;final OutputStream rows,groups;long count,groupCount,previous;int types=127;boolean sealed;
        Builder()throws IOException{
            File dir=directory;if(dir==null||!dir.isDirectory()&&!dir.mkdirs())throw invalid("Result storage is unavailable");
            file=File.createTempFile("results-",".dsr",dir);index=new File(file.getPath()+".idx");
            OutputStream row=null,group=null;
            try{row=new BufferedOutputStream(new FileOutputStream(file));group=new BufferedOutputStream(new FileOutputStream(index));row.write(new byte[HEADER]);}
            catch(IOException e){if(row!=null)row.close();if(group!=null)group.close();file.delete();index.delete();throw e;}
            rows=row;groups=group;
        }
        void add(long address,int kind,byte[] value,byte[] baseline)throws IOException{
            if(kind<0||kind>=7||value.length>8||baseline.length>8)throw invalid("Invalid result type or width");
            if(count>(Long.MAX_VALUE-HEADER)/RECORD-1)throw invalid("Result file exceeds the filesystem offset range");
            if(count>0&&Long.compareUnsigned(address,previous)<0)throw invalid("Unsorted legacy results; start a new search");
            if(count==0||address!=previous){little(groups,count,8);groupCount++;}
            little(rows,address,8);rows.write(kind);rows.write(Arrays.copyOf(value,8));rows.write(Arrays.copyOf(baseline,8));previous=address;count++;
        }
        NumericResultsJava finish(long read,long skipped)throws IOException{
            little(groups,count,8);rows.close();groups.close();
            try(RandomAccessFile f=new RandomAccessFile(file,"rw")){f.write(new byte[]{'D','S','R','3'});for(int i=0;i<8;i++)f.write((int)(read>>>(8*i))&255);for(int i=0;i<8;i++)f.write((int)(skipped>>>(8*i))&255);for(int i=0;i<8;i++)f.write((int)(count>>>(8*i)));f.write(types);f.getFD().sync();}
            try(RandomAccessFile f=new RandomAccessFile(index,"rw")){f.getFD().sync();}
            sealed=true;return new NumericResultsJava(file,index,count,groupCount,read,skipped,types);
        }
        public void close()throws IOException{IOException problem=null;try{rows.close();}catch(IOException e){problem=e;}try{groups.close();}catch(IOException e){if(problem==null)problem=e;}finally{if(!sealed){file.delete();index.delete();}}if(problem!=null)throw problem;}
    }
    NumericResultsJava(File f,File i,long n,long groups,long r,long s,int mask){file=f;index=i;count=n;groupCount=groups;read=r;skipped=s;types=mask;}
    NumericResultsJava(NumericResultsJava other){this(other.file,other.index,other.count,other.groupCount,other.read,other.skipped,other.types);unavailable.or(other.unavailable);pages=other.pages;}
    /** Page counts of the first search that produced these results (absent, zero page, zygote, searched); null when unknown. */
    long[] pages;
    static NumericResultsJava arrays(long[] a,byte[] k,byte[] v,long read,long skipped){
        try(Builder b=new Builder()){
            Integer[] order=new Integer[a.length];for(int i=0;i<a.length;i++)order[i]=i;
            Arrays.sort(order,(x,y)->Long.compareUnsigned(a[x],a[y]));
            for(int i:order)b.add(a[i],k[i],Arrays.copyOfRange(v,i*8,i*8+8),Arrays.copyOfRange(v,i*8,i*8+8));return b.finish(read,skipped);}catch(IOException e){throw new UncheckedIOException(e);}
    }
    static NumericResultsJava decode(InputStream input)throws IOException{
        InputStream in=new BufferedInputStream(input);byte[] magic=new byte[4];for(int i=0;i<4;i++){int c=in.read();if(c<0)throw new EOFException();magic[i]=(byte)c;}
        try(Builder b=new Builder()){
            long read,skipped;
            if(Arrays.equals(magic,new byte[]{'D','S','W','2'})||Arrays.equals(magic,new byte[]{'D','S','W','3'})){
                if(magic[3]=='3'){b.types=in.read();if(b.types<=0||b.types>127)throw invalid("Invalid search type mask");}
                for(;;){int kind=in.read();if(kind<0)throw new EOFException("Scan did not complete");if(kind==255)break;
                    long at=little(in,8);byte[] value=new byte[8];for(int j=0;j<8;j++){int c=in.read();if(c<0)throw new EOFException();value[j]=(byte)c;}b.add(at,kind,value,value);
                }
                read=little(in,8);skipped=little(in,8);long n=little(in,8);if(n!=b.count)throw invalid("Result count differs from trailer");
            }else if(Arrays.equals(magic,new byte[]{'D','S','W','1'})){
                read=little(in,8);skipped=little(in,8);long n=little(in,4);
                // Old UI/save refreshes can arrive unsorted. Sort bounded legacy tables;
                // large modern scans are already sorted and never take this path.
                if(n<=65536){
                    ArrayList<byte[]> records=new ArrayList<>((int)n);
                    for(int i=0;i<n;i++){byte[] row=new byte[17];for(int j=0;j<17;j++){int c=in.read();if(c<0)throw new EOFException();row[j]=(byte)c;}records.add(row);}
                    records.sort((x,y)->Long.compareUnsigned(number(x,0,8),number(y,0,8)));
                    for(byte[] row:records){byte[] value=Arrays.copyOfRange(row,9,17);b.add(number(row,0,8),row[8],value,value);}
                }else for(long i=0;i<n;i++){long at=little(in,8);int kind=in.read();byte[] value=new byte[8];for(int j=0;j<8;j++){int c=in.read();if(c<0)throw new EOFException();value[j]=(byte)c;}b.add(at,kind,value,value);}
            }else throw invalid("Invalid scan response");
            // Optional 'P' trailer: absent, zero-page, zygote-shared and searched page counts of a first search.
            int extra=in.read();long[] counted=null;if(extra=='P'){counted=new long[4];for(int i=0;i<4;i++)counted[i]=little(in,8);extra=in.read();}
            if(extra!=-1)throw invalid("Trailing result data");NumericResultsJava done=b.finish(read,skipped);done.pages=counted;return done;
        }
    }
    static NumericResultsJava open(File data)throws IOException{
        if(directory==null||!data.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile()))throw invalid("Invalid result storage path");
        File idx=new File(data.getPath()+".idx");
        try(InputStream in=new BufferedInputStream(new FileInputStream(data))){
            if(little(in,4)!=0x33525344L)throw invalid("Invalid result store");long read=little(in,8),skipped=little(in,8),n=little(in,8);int mask=in.read();if(mask<=0||mask>127)throw invalid("Invalid stored type mask");
            if(n<0||n>(Long.MAX_VALUE-HEADER)/RECORD||data.length()!=HEADER+n*RECORD||idx.length()<8||idx.length()%8!=0)throw invalid("Incomplete result store");
            long groups=idx.length()/8-1;if(groups>n)throw invalid("Invalid group index");
            try(RandomAccessFile f=new RandomAccessFile(idx,"r")){if(Long.reverseBytes(f.readLong())!=0)throw invalid("Invalid first group");f.seek(idx.length()-8);if(Long.reverseBytes(f.readLong())!=n)throw invalid("Invalid final group");}
            return new NumericResultsJava(data,idx,n,groups,read,skipped,mask);
        }
    }
    long size(){return count;}
    private synchronized byte[] record(long i){
        if(i<0||i>=count)throw new IndexOutOfBoundsException();long pos=HEADER+(long)i*RECORD;
        try{if(cacheAt<0||pos<cacheAt||pos+RECORD>cacheAt+cache.length){cacheAt=HEADER+((long)i/256)*CACHE;int n=(int)Math.min(CACHE,file.length()-cacheAt);cache=new byte[n];if(reader==null)reader=new RandomAccessFile(file,"r");reader.seek(cacheAt);reader.readFully(cache);}
            int offset=(int)(pos-cacheAt);return Arrays.copyOfRange(cache,offset,offset+RECORD);
        }catch(IOException e){cacheAt=-1;closeReader();throw new UncheckedIOException(e);}
    }
    long address(long i){return number(record(i),0,8);}
    byte kind(long i){return record(i)[8];}
    byte[] padded(long i,boolean baseline){return Arrays.copyOfRange(record(i),baseline?17:9,baseline?25:17);}
    byte[] value(long i){return Arrays.copyOf(padded(i,false),LiveValue.WIDTHS[kind(i)]);}
    synchronized void setValue(long i,byte[] value){try(RandomAccessFile f=new RandomAccessFile(file,"rw")){f.seek(HEADER+(long)i*RECORD+9);f.write(Arrays.copyOf(value,8));cacheAt=-1;}catch(IOException e){throw new UncheckedIOException(e);}}
    synchronized void setValues(Map<Long,byte[]> updates){if(updates.isEmpty())return;try(RandomAccessFile f=new RandomAccessFile(file,"rw")){for(Map.Entry<Long,byte[]> entry:updates.entrySet()){f.seek(HEADER+entry.getKey()*RECORD+9);f.write(Arrays.copyOf(entry.getValue(),8));}cacheAt=-1;}catch(IOException e){cacheAt=-1;throw new UncheckedIOException(e);}}
    synchronized void setBaseline(long i,byte[] value){try(RandomAccessFile f=new RandomAccessFile(file,"rw")){f.seek(HEADER+(long)i*RECORD+17);f.write(Arrays.copyOf(value,8));cacheAt=-1;}catch(IOException e){throw new UncheckedIOException(e);}}
    long edge(long group){try(RandomAccessFile f=new RandomAccessFile(index,"r")){f.seek(group*8);return Long.reverseBytes(f.readLong());}catch(IOException e){throw new UncheckedIOException(e);}}
    long groupOf(long typed){long a=0,b=groupCount;while(a+1<b){long m=(a+b)>>>1;if(edge(m)<=typed)a=m;else b=m;}return a;}
    NumericResultsJava subset(LongBitSet keep){try(Builder b=new Builder()){b.types=types;LongBitSet missing=new LongBitSet();for(long i=keep.nextSetBit(0);i>=0&&i<count;i=keep.nextSetBit(i+1)){if(unavailable.get(i))missing.set(b.count);b.add(address(i),kind(i),padded(i,false),padded(i,true));}NumericResultsJava out=b.finish(read,skipped);out.unavailable.or(missing);return out;}catch(IOException e){throw new UncheckedIOException(e);}}
    void send(OutputStream out,boolean baseline)throws IOException{if(count>0xffffffffL)throw invalid("Legacy transfer requires a smaller selection; numeric refinement uses the 64-bit protocol");little(out,count,4);for(long i=0;i<count;i++){little(out,address(i),8);out.write(kind(i));out.write(padded(i,baseline));}}
    void sendModern(OutputStream out,boolean baseline)throws IOException{
        out.write(new byte[]{'D','S','Q','2'});little(out,count,8);
        for(long i=0;i<count;i++){little(out,address(i),8);out.write(kind(i));out.write(padded(i,baseline));}
    }
    void checkpoint(File destination)throws IOException{
        File tmp=new File(destination.getPath()+".tmp");try{try(OutputStream out=new BufferedOutputStream(new FileOutputStream(tmp))){out.write(new byte[]{'D','S','W','3'});out.write(types);for(long i=0;i<count;i++){out.write(kind(i));little(out,address(i),8);out.write(padded(i,true));}out.write(255);little(out,read,8);little(out,skipped,8);little(out,count,8);}java.nio.file.Files.move(tmp.toPath(),destination.toPath(),java.nio.file.StandardCopyOption.ATOMIC_MOVE,java.nio.file.StandardCopyOption.REPLACE_EXISTING);}finally{tmp.delete();}
    }
    synchronized void closeReader(){if(reader!=null){try{reader.close();}catch(IOException ignored){}reader=null;}}
    void discard(){closeReader();file.delete();index.delete();}
}
