#!/usr/bin/env python3
"""
Benchmark Automatizado para o PFG (CryptoFUSE vs Sistema Nativo ext4)

Mede:
1. Throughput de Escrita e Leitura Sequencial (Arquivos de diferentes tamanhos)
2. Latência de Listagem de Diretório / Lookup (Impacto do AES-SIV na busca de nomes)
3. Acesso Aleatório (Random Access / Seeks de blocos 4KB)
Gera:
- benchmark_results.csv (dados tabulados)
- benchmark_results.json (dados completos)
"""

import os
import sys
import time
import json
import csv
import argparse

def sincronizar_disco():
    """Garante que buffers do SO sejam descarregados para o disco."""
    try:
        os.sync()
    except AttributeError:
        pass

def benchmark_escrita_leitura(caminho_base, tamanhos_mb=[1, 10, 50], repeticoes=3):
    print(f"\n--- [1] Teste de Vazão (Throughput): {caminho_base} ---")
    resultados = []
    
    for mb in tamanhos_mb:
        tamanho_bytes = mb * 1024 * 1024
        nome_arquivo = os.path.join(caminho_base, f"bench_throughput_{mb}MB.tmp")
        # Bloco de 1MB para buffer
        buffer_bloco = os.urandom(1024 * 1024)
        
        tempos_escrita = []
        tempos_leitura = []
        
        for r in range(repeticoes):
            # Teste de Escrita
            sincronizar_disco()
            t0 = time.perf_counter()
            with open(nome_arquivo, "wb") as f:
                for _ in range(mb):
                    f.write(buffer_bloco)
                f.flush()
                os.fsync(f.fileno())
            t_escrita = time.perf_counter() - t0
            tempos_escrita.append(t_escrita)
            
            # Teste de Leitura
            sincronizar_disco()
            t0 = time.perf_counter()
            with open(nome_arquivo, "rb") as f:
                while True:
                    dados = f.read(1024 * 1024)
                    if not dados:
                        break
            t_leitura = time.perf_counter() - t0
            tempos_leitura.append(t_leitura)
            
            if os.path.exists(nome_arquivo):
                os.remove(nome_arquivo)

        media_escrita = sum(tempos_escrita) / len(tempos_escrita)
        vazao_escrita_mb_s = mb / media_escrita if media_escrita > 0 else 0
        
        media_leitura = sum(tempos_leitura) / len(tempos_leitura)
        vazao_leitura_mb_s = mb / media_leitura if media_leitura > 0 else 0
        
        print(f"[{mb} MB] Escrita: {media_escrita:.4f}s ({vazao_escrita_mb_s:.2f} MB/s) | "
              f"Leitura: {media_leitura:.4f}s ({vazao_leitura_mb_s:.2f} MB/s)")
        
        resultados.append({
            "tamanho_mb": mb,
            "tempo_escrita_s": media_escrita,
            "vazao_escrita_mb_s": vazao_escrita_mb_s,
            "tempo_leitura_s": media_leitura,
            "vazao_leitura_mb_s": vazao_leitura_mb_s
        })
        
    return resultados

def benchmark_listagem_nomes(caminho_base, quantidades=[50, 200, 500, 1000]):
    print(f"\n--- [2] Teste de Nomes/Listagem (AES-SIV vs Lookup): {caminho_base} ---")
    subpasta = os.path.join(caminho_base, "bench_nomes_dir")
    os.makedirs(subpasta, exist_ok=True)
    
    resultados = []
    
    for q in quantidades:
        # 1. Criação dos arquivos com nomes únicos
        arquivos_criados = []
        t0_criacao = time.perf_counter()
        for i in range(q):
            arq = os.path.join(subpasta, f"arquivo_teste_criptografia_{i:04d}.dat")
            with open(arq, "w") as f:
                f.write(f"conteudo-{i}")
            arquivos_criados.append(arq)
        tempo_criacao = time.perf_counter() - t0_criacao
        
        # 2. Teste de listagem (os.listdir / opendir + readdir)
        tempos_listagem = []
        for _ in range(5):
            t0 = time.perf_counter()
            itens = os.listdir(subpasta)
            _ = len(itens)
            tempos_listagem.append(time.perf_counter() - t0)
            
        media_listagem_ms = (sum(tempos_listagem) / len(tempos_listagem)) * 1000.0
        
        # 3. Teste de busca pontual de arquivo individual (stat / lookup)
        tempos_lookup = []
        for i in range(min(50, q)):
            arq_busca = os.path.join(subpasta, f"arquivo_teste_criptografia_{i:04d}.dat")
            t0 = time.perf_counter()
            _ = os.path.exists(arq_busca)
            tempos_lookup.append(time.perf_counter() - t0)
            
        media_lookup_ms = (sum(tempos_lookup) / len(tempos_lookup)) * 1000.0
        
        print(f"[{q} arquivos] Listagem (readdir): {media_listagem_ms:.2f} ms | Lookup pontual: {media_lookup_ms:.4f} ms")
        
        resultados.append({
            "quantidade_arquivos": q,
            "tempo_criacao_s": tempo_criacao,
            "tempo_listagem_ms": media_listagem_ms,
            "tempo_lookup_ms": media_lookup_ms
        })
        
        # Limpeza para próxima iteração
        for arq in arquivos_criados:
            try:
                os.remove(arq)
            except OSError:
                pass
                
    try:
        os.rmdir(subpasta)
    except OSError:
        pass
        
    return resultados

def benchmark_acesso_aleatorio(caminho_base, tamanho_mb=100, num_leituras=500):
    print(f"\n--- [3] Teste de Acesso Aleatório (AES-CTR Random Access): {caminho_base} ---")
    nome_arquivo = os.path.join(caminho_base, "bench_random_access.tmp")
    
    # Cria arquivo grande
    print(f"Criando arquivo de {tamanho_mb} MB para teste de seek...")
    bloco = os.urandom(1024 * 1024)
    with open(nome_arquivo, "wb") as f:
        for _ in range(tamanho_mb):
            f.write(bloco)
        f.flush()
        os.fsync(f.fileno())
        
    import random
    offsets = [random.randint(0, (tamanho_mb * 1024 * 1024) - 4096) for _ in range(num_leituras)]
    
    tempos_seek_read = []
    with open(nome_arquivo, "rb") as f:
        for off in offsets:
            t0 = time.perf_counter()
            f.seek(off)
            _ = f.read(4096) # lê bloco de 4KB
            tempos_seek_read.append(time.perf_counter() - t0)
            
    if os.path.exists(nome_arquivo):
        os.remove(nome_arquivo)
        
    media_seek_ms = (sum(tempos_seek_read) / len(tempos_seek_read)) * 1000.0
    print(f"[4KB Random Seeks - {num_leituras} operações] Tempo médio: {media_seek_ms:.4f} ms por bloco de 4KB")
    
    return {
        "arquivo_mb": tamanho_mb,
        "leituras_4kb": num_leituras,
        "latencia_media_ms": media_seek_ms
    }

def main():
    parser = argparse.ArgumentParser(description="Benchmark para CryptoFUSE vs Nativo")
    parser.add_argument("--alvo", default="mnt", help="Diretório a testar (ex: 'mnt' para CryptoFUSE ou 'pasta_nativa' para ext4)")
    parser.add_argument("--modo", default="cryptofuse", help="Nome do cenário ('cryptofuse' ou 'nativo')")
    parser.add_argument("--saida", default="benchmark_dados.json", help="Arquivo de saída dos dados JSON")
    args = parser.parse_args()
    
    caminho = os.path.abspath(args.alvo)
    if not os.path.exists(caminho):
        print(f"[ERRO] Diretório de teste '{caminho}' não existe!")
        sys.exit(1)
        
    print(f"==================================================")
    print(f"   Iniciando Benchmark: Modo={args.modo}")
    print(f"   Diretório: {caminho}")
    print(f"==================================================")
    
    dados_benchmark = {
        "modo": args.modo,
        "diretorio": caminho,
        "throughput": benchmark_escrita_leitura(caminho, tamanhos_mb=[1, 10, 50]),
        "listagem_nomes": benchmark_listagem_nomes(caminho, quantidades=[50, 200, 500, 1000]),
        "random_access": benchmark_acesso_aleatorio(caminho, tamanho_mb=50, num_leituras=200)
    }
    
    nome_json = f"benchmark_{args.modo}.json"
    with open(nome_json, "w") as f:
        json.dump(dados_benchmark, f, indent=4)
        
    print(f"\n[OK] Benchmark concluído com sucesso!")
    print(f"Dados gravados em: {nome_json}")

if __name__ == "__main__":
    main()
