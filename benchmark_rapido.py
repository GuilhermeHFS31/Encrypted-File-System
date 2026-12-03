#!/usr/bin/env python3
"""
Benchmark Calibrado e Rápido para o PFG (CryptoFUSE vs Sistema Nativo ext4)

Projetado especificamente para:
1. Tamanhos realistas para protótipo FUSE em userspace: 64 KB, 256 KB, 512 KB, 1024 KB (1 MB) e 2048 KB (2 MB).
2. Feedback em tempo real linha a linha com flush=True (sem travamento aparente no terminal).
3. Medição de Throughput de Escrita e Leitura.
4. Medição de Listagem de Diretório com nomes cifrados (AES-SIV) vs Nativo.
5. Salvamento automático dos resultados em JSON e CSV prontos para os gráficos do relatório.
"""

import os
import sys
import time
import json
import csv
import argparse

def sincronizar_disco():
    """Tenta descarregar buffers do SO de forma não bloqueante."""
    try:
        os.sync()
    except Exception:
        pass

def benchmark_throughput_rapido(caminho_base, tamanhos_kb=[64, 256, 512, 1024, 2048], repeticoes=3):
    print(f"\n=======================================================", flush=True)
    print(f" [1] Teste de Vazão (Throughput): {caminho_base}", flush=True)
    print(f"=======================================================", flush=True)
    resultados = []

    for kb in tamanhos_kb:
        tamanho_bytes = kb * 1024
        nome_arquivo = os.path.join(caminho_base, f"bench_temp_{kb}KB.tmp")
        dados_buffer = os.urandom(tamanho_bytes)
        
        tempos_escrita = []
        tempos_leitura = []

        rotulo = f"{kb} KB" if kb < 1024 else f"{kb/1024:.1f} MB"
        print(f"\n>>> Testando tamanho: {rotulo} ({repeticoes} repetições)", flush=True)

        for r in range(1, repeticoes + 1):
            print(f"  [Repetição {r}/{repeticoes}] Escrevendo...", end="", flush=True)
            
            # 1. Mede Escrita
            t0 = time.perf_counter()
            with open(nome_arquivo, "wb") as f:
                f.write(dados_buffer)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            t_escrita = time.perf_counter() - t0
            tempos_escrita.append(t_escrita)
            vazao_escrita_parcial = (tamanho_bytes / (1024 * 1024)) / t_escrita if t_escrita > 0 else 0
            print(f" OK ({t_escrita:.3f}s, {vazao_escrita_parcial:.2f} MB/s) | Lendo...", end="", flush=True)

            # 2. Mede Leitura
            t0 = time.perf_counter()
            with open(nome_arquivo, "rb") as f:
                lidos = f.read()
            t_leitura = time.perf_counter() - t0
            tempos_leitura.append(t_leitura)
            vazao_leitura_parcial = (tamanho_bytes / (1024 * 1024)) / t_leitura if t_leitura > 0 else 0
            print(f" OK ({t_leitura:.3f}s, {vazao_leitura_parcial:.2f} MB/s)", flush=True)

            # Limpa arquivo temporário
            if os.path.exists(nome_arquivo):
                try:
                    os.remove(nome_arquivo)
                except OSError:
                    pass

        media_escrita = sum(tempos_escrita) / len(tempos_escrita)
        vazao_escrita = (tamanho_bytes / (1024 * 1024)) / media_escrita if media_escrita > 0 else 0

        media_leitura = sum(tempos_leitura) / len(tempos_leitura)
        vazao_leitura = (tamanho_bytes / (1024 * 1024)) / media_leitura if media_leitura > 0 else 0

        print(f"==> Média [{rotulo}]: Escrita = {vazao_escrita:.2f} MB/s | Leitura = {vazao_leitura:.2f} MB/s", flush=True)

        resultados.append({
            "tamanho_kb": kb,
            "rotulo": rotulo,
            "tempo_escrita_s": media_escrita,
            "vazao_escrita_mb_s": vazao_escrita,
            "tempo_leitura_s": media_leitura,
            "vazao_leitura_mb_s": vazao_leitura
        })

    return resultados

def benchmark_nomes_rapido(caminho_base, quantidades=[20, 50, 100, 200]):
    print(f"\n=======================================================", flush=True)
    print(f" [2] Teste de Cifragem de Nomes (AES-SIV / readdir): {caminho_base}", flush=True)
    print(f"=======================================================", flush=True)

    subpasta = os.path.join(caminho_base, "bench_nomes_temp")
    os.makedirs(subpasta, exist_ok=True)
    resultados = []

    for q in quantidades:
        print(f"\n>>> Testando diretório com {q} arquivos...", flush=True)
        
        # Cria arquivos pequenos
        print(f"  Criando {q} arquivos com nomes únicos...", end="", flush=True)
        t0_cria = time.perf_counter()
        for i in range(q):
            arq = os.path.join(subpasta, f"relatorio_pfg_arquivo_{i:04d}.txt")
            with open(arq, "w") as f:
                f.write("teste-pfg")
        t_cria = time.perf_counter() - t0_cria
        print(f" Concluído em {t_cria:.3f}s", flush=True)

        # Mede Listagem (readdir) repetindo 5 vezes para média confiável
        tempos_list = []
        for _ in range(5):
            t0 = time.perf_counter()
            itens = os.listdir(subpasta)
            tempos_list.append(time.perf_counter() - t0)

        media_list_ms = (sum(tempos_list) / len(tempos_list)) * 1000
        print(f"  Tempo médio de listagem (os.listdir): {media_list_ms:.3f} ms ({len(itens)} itens lidos)", flush=True)

        # Mede busca pontual (stat/lookup) em 20 arquivos
        tempos_stat = []
        amostra = min(q, 20)
        for i in range(amostra):
            arq = os.path.join(subpasta, f"relatorio_pfg_arquivo_{i:04d}.txt")
            t0 = time.perf_counter()
            _ = os.stat(arq)
            tempos_stat.append(time.perf_counter() - t0)

        media_stat_ms = (sum(tempos_stat) / len(tempos_stat)) * 1000
        print(f"  Tempo médio de busca pontual (stat/lookup): {media_stat_ms:.4f} ms por arquivo", flush=True)

        resultados.append({
            "quantidade_arquivos": q,
            "tempo_criacao_s": t_cria,
            "tempo_listagem_ms": media_list_ms,
            "tempo_stat_ms": media_stat_ms
        })

        # Limpa os arquivos criados
        for i in range(q):
            arq = os.path.join(subpasta, f"relatorio_pfg_arquivo_{i:04d}.txt")
            if os.path.exists(arq):
                try:
                    os.remove(arq)
                except OSError:
                    pass

    # Remove subpasta
    try:
        os.rmdir(subpasta)
    except OSError:
        pass

    return resultados

def main():
    parser = argparse.ArgumentParser(description="Benchmark Rápido e Calibrado para o PFG")
    parser.add_argument("--alvo", default="mnt", help="Diretório alvo (ex: mnt ou pasta_nativa)")
    parser.add_argument("--modo", default="cryptofuse", choices=["cryptofuse", "nativo"],
                        help="Modo de teste para identificar o arquivo de saída")
    args = parser.parse_args()

    caminho = os.path.abspath(args.alvo)
    if not os.path.exists(caminho):
        print(f"[ERRO] O diretório '{caminho}' não existe!", flush=True)
        sys.exit(1)

    print("==================================================", flush=True)
    print(f"   Iniciando Benchmark Calibrado: Modo = {args.modo.upper()}", flush=True)
    print(f"   Diretório alvo: {caminho}", flush=True)
    print("==================================================", flush=True)

    t_inicio = time.time()

    # 1. Throughput
    res_throughput = benchmark_throughput_rapido(caminho)

    # 2. Nomes / Listagem
    res_nomes = benchmark_nomes_rapido(caminho)

    tempo_total = time.time() - t_inicio

    print(f"\n==================================================", flush=True)
    print(f" Benchmark concluído com sucesso em {tempo_total:.2f} segundos!", flush=True)
    print("==================================================", flush=True)

    # Salva arquivos de resultados
    arquivo_json = f"benchmark_rapido_{args.modo}.json"
    dados_completos = {
        "modo": args.modo,
        "diretorio": caminho,
        "tempo_total_s": tempo_total,
        "throughput": res_throughput,
        "nomes": res_nomes
    }
    with open(arquivo_json, "w", encoding="utf-8") as f:
        json.dump(dados_completos, f, indent=4, ensure_ascii=False)
    print(f"[ARQUIVO] Dados salvos em: {arquivo_json}", flush=True)

    arquivo_csv = f"benchmark_rapido_{args.modo}_throughput.csv"
    with open(arquivo_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["tamanho_kb", "rotulo", "tempo_escrita_s", "vazao_escrita_mb_s", "tempo_leitura_s", "vazao_leitura_mb_s"])
        writer.writeheader()
        writer.writerows(res_throughput)
    print(f"[ARQUIVO] Tabela CSV de vazão salva em: {arquivo_csv}", flush=True)

if __name__ == "__main__":
    main()
