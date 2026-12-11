$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
$cu = Join-Path $root "src\miner\cuda_miner_kernel.cu"
$outDir = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$dll = Join-Path $outDir "quickpay_cuda_miner.dll"

$gencode = @(
    "-gencode=arch=compute_75,code=sm_75",
    "-gencode=arch=compute_80,code=sm_80",
    "-gencode=arch=compute_86,code=sm_86",
    "-gencode=arch=compute_89,code=sm_89",
    "-gencode=arch=compute_90,code=sm_90",
    "-gencode=arch=compute_100,code=sm_100",
    "-gencode=arch=compute_120,code=sm_120",
    "-gencode=arch=compute_120,code=compute_120"
) -join " "

cmd /c "`"$vcvars`" >nul 2>&1 && nvcc -O3 $gencode --shared `"$cu`" -o `"$dll`""
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "Built CUDA miner DLL: $dll"
