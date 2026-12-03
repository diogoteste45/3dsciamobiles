package com.contatg.ciamobiles;
import java.io.*;import java.nio.*;
final class Converter {
 static long align(long n,long a){return (n+a-1)/a*a;}
 static long u32(byte[] b,int p){return Integer.toUnsignedLong(ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).getInt(p));}
 static byte[] read(RandomAccessFile f,long p,int n)throws IOException{byte[] b=new byte[n];f.seek(p);f.readFully(b);return b;}
 static void zeros(OutputStream o,long n)throws IOException{byte[] b=new byte[65536];while(n>0){int k=(int)Math.min(n,b.length);o.write(b,0,k);n-=k;}}
 static void convert(RandomAccessFile f,OutputStream o)throws IOException{
 byte[] h=read(f,0,32);long hs=u32(h,0),cert=u32(h,8),ticket=u32(h,12),tmd=u32(h,16);
 if(hs<0x2020||hs>f.length())throw new IOException("CIA inválido");
 long tp=align(align(align(hs,64)+cert,64)+ticket,64),cp=align(tp+tmd,64);
 byte[] sig=read(f,tp,4);int st=ByteBuffer.wrap(sig).getInt();int sb;switch(st){case 0x10000:case 0x10003:sb=0x240;break;case 0x10001:case 0x10004:sb=0x140;break;case 0x10002:case 0x10005:sb=0x80;break;default:throw new IOException("TMD inválido");}
 byte[] body=read(f,tp+sb,0xc4);ByteBuffer bb=ByteBuffer.wrap(body);long title=bb.getLong(0x4c);if((title>>>32)!=0x00040000L)throw new IOException("Somente jogos base");int count=Short.toUnsignedInt(bb.getShort(0x9e));if(count<1||count>256||sb+0x9c4L+48L*count>tmd)throw new IOException("Tabela TMD inválida");
 byte[] bitmap=read(f,0x20,0x2000);long pos=cp;long[] offsets=new long[8],sizes=new long[8];byte[][] headers=new byte[8][];int slots=0;
 for(int i=0;i<count;i++){ByteBuffer rec=ByteBuffer.wrap(read(f,tp+sb+0x9c4L+48L*i,48));int idx=Short.toUnsignedInt(rec.getShort(4)),type=Short.toUnsignedInt(rec.getShort(6));long size=rec.getLong(8);if((bitmap[idx/8]&(0x80>>(idx%8)))==0)continue;if(size<512||size>f.length()-pos)throw new IOException("Conteúdo truncado");if((type&1)!=0)throw new IOException("CIA criptografado");byte[] nc=read(f,pos,512);if(nc[256]!='N'||nc[257]!='C'||nc[258]!='C'||nc[259]!='H')throw new IOException("Conteúdo não NCCH");if(idx>=8||sizes[idx]!=0)throw new IOException("Partição não suportada");if((nc[0x18f]&4)==0)throw new IOException("NCCH criptografado");offsets[idx]=pos;sizes[idx]=size;headers[idx]=nc;slots++;pos+=size;}
 if(sizes[0]==0||slots==0)throw new IOException("Partição principal ausente");
 byte[] ncsd=new byte[0x200];ByteBuffer n=ByteBuffer.wrap(ncsd).order(ByteOrder.LITTLE_ENDIAN);n.putInt(0x100,0x4453434e);System.arraycopy(headers[0],0x108,ncsd,0x108,8);long dest=0x4000;
 for(int i=0;i<8;i++)if(sizes[i]>0){long len=align(sizes[i],512);if(dest/512+len/512>0xffffffffL)throw new IOException("ROM grande demais");n.putInt(0x120+i*8,(int)(dest/512));n.putInt(0x124+i*8,(int)(len/512));System.arraycopy(headers[i],0x108,ncsd,0x190+i*8,8);dest+=len;}
 n.putInt(0x104,(int)(dest/512));o.write(ncsd);zeros(o,0x4000-512);byte[] buf=new byte[1048576];for(int i=0;i<8;i++)if(sizes[i]>0){f.seek(offsets[i]);long left=sizes[i];while(left>0){int k=(int)Math.min(left,buf.length);f.readFully(buf,0,k);o.write(buf,0,k);left-=k;}zeros(o,align(sizes[i],512)-sizes[i]);}
 }
}
