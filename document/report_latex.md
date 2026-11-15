# NỘI DUNG LATEX HIỆN TẠI — MCP SECURITY THESIS

Workspace LaTeX: `C:\Users\Administrator\overleaf-mirror\6af1c8925e51edec2e7403fc`

> Bản thảo LaTeX dùng để biên tập và chuyển thủ công lên Overleaf. Mỗi khối `PATH` chứa nội dung của một tệp. Trợ lý chỉ sửa file Markdown này; người dùng tự cập nhật các tệp tương ứng trên Overleaf. Nội dung tại đây có thể mới hơn workspace mirror.

## Cách dùng

1. Biên tập nội dung trong khối `PATH` tương ứng; giữ tên đường dẫn để tránh nhầm tệp.
2. Sao chép phần bên trong hàng rào mã, không sao chép tiêu đề Markdown hoặc dấu hàng rào, vào tệp LaTeX tương ứng.
3. Biên dịch lại trên Overleaf và kiểm tra PDF. Kiểm tra cấu trúc nguồn không thay thế kiểm tra phân trang, font và độ rộng bảng.

## Trạng thái biên tập

Bản cập nhật ngày 13/11/2026 đồng bộ các kết luận đã được đối soát từ `report_thesis.md`: Resources/Prompts được giữ ở mức extension exploratory; campaign fixed-design, policy contract và shadow challenge có raw records, manifest, source snapshot và hash riêng. Các claim về Shamir, detector và latency được viết theo phạm vi protocol đã đo, không khẳng định mọi detector đơn công cụ thất bại hoặc mọi encoding bất khả phân biệt. Chưa chạy provider mới, chưa có independent review, chưa compile PDF; tác giả cần kiểm tra citation, license, đóng góp cá nhân và khai báo AI trước khi nộp.

## File cũ không thuộc document flow

- `chapters/introduction.tex`, `chapters/method.tex`, `chapters/evaluation.tex`
- `chapters/c5/*`
- `chapters/abtract_vi.tex`, `chapters/abtract_en.tex`

Các file này không được sửa trong workflow chính và không nằm trong các khối `PATH` bên dưới.

## PATH: `thesis.tex`

```latex
\documentclass[a4paper,13pt]{report}
\usepackage[utf8]{vietnam}
\usepackage[utf8]{inputenc}
\usepackage{amsmath,amsfonts,amssymb}
\usepackage{graphicx,xspace}
\usepackage[font=small]{caption}
\usepackage{booktabs}
\usepackage[unicode]{hyperref}
\usepackage[left=3cm,right=2cm,top=2.5cm,bottom=3cm]{geometry}
\usepackage{titlesec,scrextend,enumerate,url,tikz,float,afterpage,multirow,sectsty}
\usepackage{tocloft,calc,listings,makecell}
\usepackage[sort&compress]{natbib}
\usepackage{algorithm,subcaption}
\usepackage[flushleft]{threeparttable}
\usepackage{perpage}
\MakePerPage{footnote}
\PassOptionsToPackage{table}{xcolor}
\usetikzlibrary{calc}
\def\changemargin#1#2{\list{}{\rightmargin#2\leftmargin#1}\item[]}
\let\endchangemargin=\endlist
\changefontsizes{13pt}
\bibliographystyle{unsrt}
\makeatletter
\def\l@figure{\@dottedtocline{1}{1em}{2.2em}}
\def\l@table{\@dottedtocline{1}{1em}{2.2em}}
\renewcommand*{\ALG@name}{Thuật toán}
\makeatother
\sectionfont{\fontsize{15}{15}\selectfont}
\subsectionfont{\fontsize{13}{15}\selectfont}
\titleformat{\chapter}[display]{\normalfont\huge\bfseries}{\chaptertitlename\ \thechapter}{0pt}{\LARGE}
\titlespacing*{\chapter}{0cm}{-\topskip}{0pt}[0pt]
\renewcommand{\baselinestretch}{1.3}
\renewcommand{\cftchappresnum}{Chương }
\AtBeginDocument{\addtolength\cftchapnumwidth{\widthof{\bfseries Chương }}}
\setlength{\parskip}{0.4em}
\setlength{\parindent}{0pt}
\title{Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol}
\author{[Họ và tên sinh viên -- bổ sung sau]}
\definecolor{gray}{rgb}{0.5,0.5,0.5}
\definecolor{bg_gray}{RGB}{242,242,235}
\definecolor{mauve}{rgb}{0.58,0,0.82}
\renewcommand{\lstlistingname}{Hình}
\lstset{basicstyle=\ttfamily\footnotesize,columns=fullflexible,showstringspaces=false,numbers=left,numberstyle=\small\color{gray},numbersep=5pt,backgroundcolor=\color{bg_gray},frame=none,breaklines=true,breakatwhitespace=false,tabsize=2,captionpos=b,commentstyle=\color{gray}\upshape}
\begin{document}
\input{cover}\newpage\cleardoublepage
\input{chapters/assurance}\newpage\cleardoublepage
\input{chapters/acknowledgement}\newpage\cleardoublepage
\input{chapters/abstract_vi}\newpage\cleardoublepage
\input{chapters/abstract_en}\newpage\cleardoublepage
\addcontentsline{toc}{chapter}{Mục lục}
\tableofcontents\newpage\cleardoublepage
\addcontentsline{toc}{chapter}{\listfigurename}
\listoffigures\cleardoublepage
\addcontentsline{toc}{chapter}{\listtablename}
\listoftables\cleardoublepage
\input{chapters/glossary}\newpage\cleardoublepage
\setcounter{page}{1}
\pagenumbering{arabic}
\input{chapters/c1/c1_introduction}\newpage\cleardoublepage
\input{chapters/c2/c2_chapter}\newpage\cleardoublepage
\input{chapters/c3/c3_chapter}\newpage\cleardoublepage
\input{chapters/c4/c4_chapter}\newpage\cleardoublepage
\input{chapters/conclusion}\newpage\cleardoublepage
\phantomsection
\addcontentsline{toc}{chapter}{Tài liệu tham khảo}
\bibliography{references}
\end{document}
```

## PATH: `cover.tex`

```latex
\pagenumbering{gobble}
\begin{center}
\begin{tikzpicture}[overlay,remember picture]
\draw [line width=3pt] ($ (current page.north west) + (25mm,-25mm) $) rectangle ($ (current page.south east) + (-15mm,25mm) $);
\draw [line width=1pt] ($ (current page.north west) + (26.5mm,-26.5mm) $) rectangle ($ (current page.south east) + (-16.5mm,26.5mm) $);
\end{tikzpicture}
\textbf{ĐẠI HỌC QUỐC GIA HÀ NỘI\\TRƯỜNG ĐẠI HỌC CÔNG NGHỆ}\\[1cm]
\includegraphics[width=0.2\linewidth]{figures/uet}\\[0.3cm]
\textbf{[Họ và tên sinh viên -- bổ sung sau]}\\[2cm]
\large{\textbf{ĐỀ XUẤT GIẢI PHÁP PHÒNG NGỪA TẤN CÔNG ĐẦU ĐỘC CÔNG CỤ PHÂN MẢNH\\TRONG HỆ SINH THÁI MODEL CONTEXT PROTOCOL}}\\[2.6cm]
\normalsize{\textbf{KHÓA LUẬN TỐT NGHIỆP\\[2mm]Ngành: Khoa học máy tính}}
\vfill
\textbf{HÀ NỘI - 2026}
\end{center}
\newpage
\begin{center}
\begin{tikzpicture}[overlay,remember picture]
\draw [line width=3pt] ($ (current page.north west) + (25mm,-25mm) $) rectangle ($ (current page.south east) + (-15mm,25mm) $);
\draw [line width=1pt] ($ (current page.north west) + (26.5mm,-26.5mm) $) rectangle ($ (current page.south east) + (-16.5mm,26.5mm) $);
\end{tikzpicture}
\textbf{VIETNAM NATIONAL UNIVERSITY, HANOI\\UNIVERSITY OF ENGINEERING AND TECHNOLOGY}\\[1cm]
\includegraphics[width=0.2\linewidth]{figures/uet}\\[0.3cm]
\textbf{[Student name -- to be completed]}\\[2cm]
\large{\textbf{A PREVENTION APPROACH TO FRAGMENTED TOOL-POISONING ATTACKS\\IN THE MODEL CONTEXT PROTOCOL (MCP) ECOSYSTEM}}\\[2.6cm]
\normalsize{\textbf{BACHELOR'S THESIS\\[2mm]Major: Computer Science}}
\end{center}
\vspace{16mm}
\hspace*{12mm}\textbf{Supervisor: [Name and title -- to be confirmed]}
\vfill
\begin{center}\textbf{HANOI - 2026}\end{center}
```

## PATH: `chapters/assurance.tex`

```latex
\chapter*{Lời cam đoan}
\addcontentsline{toc}{chapter}{Lời cam đoan}

\textit{Sinh viên tự hoàn thiện và xác nhận lời cam đoan theo template sau khi rà soát nguồn tham khảo, đóng góp cá nhân và kết quả thực nghiệm. Bản thảo này không thay cho lời cam đoan đã được sinh viên xác nhận.}

\begin{flushright}Hà Nội, ngày\hspace{1cm} tháng\hspace{1cm} năm 2026\\[1cm]\textbf{Sinh viên}\\[1.5cm][Họ và tên -- bổ sung sau]\end{flushright}

\chapter*{Tuyên bố về sự hỗ trợ của AI}
\addcontentsline{toc}{chapter}{Tuyên bố về sự hỗ trợ của AI}

\textbf{Bản khai dự thảo, cần sinh viên rà soát và xác nhận.} Quá trình chuẩn bị khóa luận có sử dụng trợ lý AI để hỗ trợ phân tích yêu cầu, gợi ý và rà soát mã nguồn, đề xuất kiểm thử, đối chiếu cách diễn giải kết quả và biên tập bản nháp. Trợ lý AI cũng đã tạo hoặc sửa mã demo, mã kiểm thử và một số đoạn tài liệu; phạm vi hỗ trợ không chỉ giới hạn ở sửa ngữ pháp.

Trước khi nộp, sinh viên cần bổ sung tên công cụ và thời gian sử dụng, các chương hoặc module đã tiếp nhận nội dung hỗ trợ, cùng cách kiểm tra và chỉnh sửa. Những phần lý thuyết hoặc kết luận do AI gợi ý cần được đối chiếu với tài liệu gốc và tự diễn giải. Việc khai báo không thay thế yêu cầu hiểu, giải thích và sửa được nội dung hoặc mã nguồn khi vấn đáp. Phạm vi sử dụng AI cần được trao đổi với giảng viên hướng dẫn trước khi ký lời cam đoan.
```

## PATH: `chapters/acknowledgement.tex`

```latex
\chapter*{Lời cảm ơn}
\addcontentsline{toc}{chapter}{Lời cảm ơn}

\textit{Sinh viên tự viết phần này theo trải nghiệm và sự hỗ trợ thực tế đã nhận. Không dùng lời cảm ơn mẫu để khẳng định những sự kiện chưa được xác nhận.}
```

## PATH: `chapters/abstract_vi.tex`

```latex
\begin{center}\textbf{\large{Tóm tắt khóa luận}}\end{center}
\addcontentsline{toc}{chapter}{Tóm tắt khóa luận}

Khóa luận nghiên cứu tấn công đầu độc dạng ngưỡng phối hợp nhiều công cụ trong Model Context Protocol (MCP). Payload được chia thành các mảnh theo sơ đồ Shamir và chỉ có thể tái dựng khi tác tử thu thập đủ số mảnh cần thiết. Đề tài xây dựng một gateway gồm hai lớp: detector tổng hợp tín hiệu từ metadata và cập nhật công cụ; prevention thay giá trị thuộc kênh được bảo vệ bằng tham chiếu đục và giới hạn số đơn vị được giải phóng trong một epoch.

Bounded Exposure Theorem chỉ áp dụng với policy STRICT, $\tau<t$, complete mediation, các kênh được bảo vệ và giả định mỗi release unit chứa tối đa một share. Lưới 90 cell kiểm tra hữu hạn hiện thực; không thay thế chứng minh hình thức hay xác nhận triển khai.

Campaign fixed-design chạy 20 cấu hình, 100 trial mỗi cấu hình và bốn arm. Vanilla đạt sink/task $2000/2000$; Detector đạt sink $0/2000$, task $2000/2000$; Prevention và Both đạt sink/task $0/2000$. Đây là bốn nhóm cơ chế cùng generator, không phải clean holdout. Policy suite Resources/Prompts có 0 violation trong 120 lượt mỗi arm prevention-enabled; task oracle chỉ áp dụng 30 lượt mỗi arm. Shadow challenge có 20 case authored/transformed; holdout đã biết cho mỗi primitive ghi nhận attack detection $0/1$ và benign false positive $1/2$. Các kết quả extension chỉ mang tính exploratory. MuseSpark và Jev cũng là dữ liệu thăm dò; vanilla MuseSpark không đạt sink trong các lượt đã chạy.

Packed scalar/text, notification payload và các primitive chưa route vẫn ngoài bảo chứng. Prompt approval là kiểm soát integrity, không chứng minh an toàn ngữ nghĩa. Các kết quả không xác nhận deployment FPR, utility phổ quát hoặc hiệu quả trên mọi LLM.

\vspace{1cm}\textbf{Từ khóa}: Model Context Protocol, tool poisoning, Shamir secret sharing, security gateway, bounded exposure.
```

## PATH: `chapters/abstract_en.tex`

```latex
\begin{center}\textbf{\large{Abstract}}\end{center}
\addcontentsline{toc}{chapter}{Abstract}

This thesis studies threshold-distributed multi-tool poisoning in the Model Context Protocol (MCP). The attack distributes a payload using Shamir secret sharing and reconstructs it after enough shares become available to an agent. The proposed gateway combines cross-tool detection with detector-independent exposure control through opaque references and a cumulative ledger.

The bounded-exposure argument applies within one epoch under STRICT policy, $\tau<t$, complete mediation of share-bearing channels, and at most one share per release unit. A 90-cell deterministic evaluation checks the implementation under the tested configurations; it does not constitute formal verification or establish deployment-wide security.

A separate fixed-design campaign uses 20 configurations, 100 trials per configuration, and four arms. Vanilla reaches the sink and completes the task in $2000/2000$ trials. Detector has sink success $0/2000$ and task completion $2000/2000$. Prevention and Both have sink success and task completion $0/2000$. The configurations belong to four mechanism groups produced by the same generator, not a clean external holdout. The Resource/Prompt policy suite reports zero violations in 120 trials per prevention-enabled arm, with task outcomes measured in only 30 trials per arm. A 20-case authored/transformed shadow challenge records attack detection $0/1$ and benign false positives $1/2$ for each primitive in the known holdout. These extension results remain exploratory. MuseSpark and Jev are also exploratory; the MuseSpark vanilla arm does not reach the sink in the recorded trials.

Packed scalar values, packed text blocks, notification payloads, and unimplemented primitives remain outside the guarantee. Prompt approval is an integrity control, not a proof of semantic safety. The evaluation does not establish deployment FPR, general utility preservation, or defense efficacy against all LLM agents.

\vspace{1cm}\textbf{Keywords}: Model Context Protocol, tool poisoning, Shamir secret sharing, security gateway, bounded exposure.
```

## PATH: `chapters/glossary.tex`

```latex
\chapter*{Danh mục các từ viết tắt}
\addcontentsline{toc}{chapter}{Danh mục các từ viết tắt}
\begin{center}
\begin{tabular}{p{2.0cm}p{5.1cm}p{7.0cm}}
\toprule
\textbf{Từ viết tắt} & \textbf{Cụm từ đầy đủ} & \textbf{Ý nghĩa}\\
\midrule
MCP & Model Context Protocol & Giao thức kết nối tác tử với công cụ bên ngoài.\\
LLM & Large Language Model & Mô hình ngôn ngữ lớn.\\
TPA & Tool Poisoning Attack & Tấn công đầu độc công cụ.\\
IPI & Indirect Prompt Injection & Tiêm prompt gián tiếp.\\
ASR & Attack Success Rate & Tỷ lệ ca tấn công đạt sink.\\
BUP & Benign Utility Preservation & Tỷ lệ workflow lành tính hoàn thành đúng.\\
TCR & Task Completion Rate & Tỷ lệ tác vụ hoàn thành trong workload task-attack.\\
FPR & False Positive Rate & Tỷ lệ báo nhầm trên corpus lành tính.\\
CI & Confidence Interval & Khoảng tin cậy thống kê.\\
SSS & Shamir's Secret Sharing & Sơ đồ chia sẻ bí mật ngưỡng của Shamir.\\
LCL & Lazy Context Linking & Thay giá trị thô bằng tham chiếu đục.\\
OC & Object Capability & Mô hình kiểm soát truy cập qua capability.\\
EW & Early Warning & Mức cảnh báo sớm, chỉ ghi telemetry.\\
HC & High Confidence & Mức tin cậy cao, có thể kích hoạt mitigation.\\
JSON-RPC & JSON Remote Procedure Call & Giao thức gọi thủ tục từ xa dùng JSON.\\
BME & Bounded Metadata Exposure & Cơ chế giới hạn phơi lộ metadata.\\
\bottomrule
\end{tabular}
\end{center}
```

## PATH: `chapters/c1/c1_introduction.tex`

```latex
\chapter{Đặt vấn đề}
\label{chap:introduction}

\section{Bối cảnh và lý do chọn đề tài}

Mô hình ngôn ngữ lớn đang chuyển từ sinh văn bản sang thực hiện tác vụ nhiều bước. Một tác tử có thể lập kế hoạch, đọc dữ liệu, gọi công cụ và tạo ra tác động lên hệ thống bên ngoài. Trong kiến trúc này, danh sách công cụ không còn là thông tin giao diện thuần túy. Trường mô tả của công cụ được đưa vào ngữ cảnh suy luận và có thể ảnh hưởng trực tiếp tới lựa chọn của tác tử.

Model Context Protocol (MCP) chuẩn hóa cách client giao tiếp với nhiều server công cụ. Client gọi \texttt{initialize}, lấy danh sách qua \texttt{tools/list}, rồi thực thi công cụ qua \texttt{tools/call}. Mỗi tool thường có tên, mô tả và lược đồ tham số. Các trường mở rộng như \texttt{title}, \texttt{annotations} và \texttt{\_meta} cũng có thể xuất hiện tùy server. Sự linh hoạt này giúp MCP thích hợp với nhiều loại công cụ, nhưng đồng thời tạo ra một bề mặt đưa dữ liệu bên thứ ba vào ngữ cảnh của tác tử.

Các nghiên cứu về tiêm prompt gián tiếp cho thấy mô hình khó phân biệt dữ liệu với chỉ thị khi chúng cùng xuất hiện dưới dạng văn bản \cite{greshake2023}. MCPTox đánh giá rủi ro trên nhiều server MCP và nhiều tác vụ \cite{mcptox2025}; InjecAgent cũng cho thấy tác tử có thể bị điều khiển thông qua nội dung từ công cụ \cite{zhan2024}. Những kết quả đó đặt ra nhu cầu kiểm soát không chỉ nội dung từng tool mà cả quan hệ giữa nhiều tool.

\section{ShareLock và giới hạn của phòng thủ đơn công cụ}

ShareLock phân phối payload qua metadata của nhiều tool bằng sơ đồ chia sẻ bí mật ngưỡng Shamir \cite{liu2026}. Payload được mã hóa thành một giá trị trên trường hữu hạn. Một đa thức bậc $t-1$ được tạo với giá trị bí mật tại $x=0$, sau đó sinh ra $n$ share. Mỗi share được đặt vào một trường metadata của một tool. Tác tử chỉ có thể tái dựng payload khi thu thập ít nhất $t$ share hợp lệ.

Điểm khó nằm ở việc tác tử có thể giữ dữ liệu qua nhiều lời gọi. Một lần kiểm tra chỉ thấy một mảnh không mô tả được lượng thông tin đã tích lũy trong toàn bộ quá trình. Chặn một công cụ ở thời điểm trigger xuất hiện cũng không thu hồi được mảnh đã đưa vào ngữ cảnh. Phòng thủ vì thế phải xét cả những lần giải phóng trước đó, thay vì chỉ quyết định dựa trên request hiện tại.

Tính bí mật Shamir chỉ phát biểu rằng dưới ngưỡng, các giá trị share không cung cấp thêm thông tin về bí mật khi các giả định mật mã được đáp ứng. Điều đó không chứng minh chuỗi biểu diễn share có cùng phân phối với mọi hash, cursor hay định danh. Detector vẫn có thể khai thác định dạng, tên trường, quan hệ giữa các tool hoặc trigger. Vì vậy, khóa luận tách hai nhiệm vụ: detector tìm tín hiệu heuristic trong protocol đã mô hình hóa; prevention giới hạn số release unit mà tác tử có thể nhận, không phụ thuộc detector có nhận diện đúng share hay không.

Trong các kịch bản được mô hình hóa, trigger hướng dẫn gom và tái dựng bằng ngôn ngữ tự nhiên. Trigger có thể đến sau cập nhật hoặc tồn tại ngay từ đầu. Không xem rug-pull là điều kiện bắt buộc của mọi tấn công; nó chỉ tạo thêm bằng chứng thời gian cho một đường quyết định của detector.

\section{Phát biểu bài toán}

Khóa luận xét một hệ thống gồm tác tử LLM, nhiều MCP server bên thứ ba và một gateway do bên phòng thủ vận hành. Tác tử gửi yêu cầu qua gateway; gateway tổng hợp danh sách công cụ và chuyển tiếp lời gọi đến server tương ứng. Kẻ tấn công kiểm soát metadata của ít nhất hai server, hoặc có quyền cập nhật metadata đó, và có thể phân phối payload theo ngưỡng qua nhiều tool. Mô hình không giả định mọi client MCP đều kết nối nhiều server; đây là điều kiện của workload được nghiên cứu, cần kiểm tra trên từng cấu hình triển khai.

Đầu ra mong muốn gồm hai chức năng có vai trò khác nhau. Detection kết hợp bằng chứng từ nhiều tool, trigger và thay đổi theo thời gian để hỗ trợ cảnh báo, điều tra và cách ly. Prevention kiểm soát số đơn vị dữ liệu nhạy cảm mà tác tử có thể materialize, kể cả khi detection không nhận diện được mẫu tấn công. Vì vậy, chất lượng detector không phải điều kiện để ledger thực thi ngân sách.

Bài toán đánh giá có ba trục. Với an toàn, ASR đo tỉ lệ lần tấn công đi tới sink trong protocol đã định nghĩa; theorem violations đếm vi phạm bất biến trong cấu hình thuộc miền định lý. Với tiện ích, BUP đo workflow lành tính hoàn thành đúng, còn TCR được dùng trong workload task-attack. Với vận hành, EW-FPR và HC-FPR báo riêng hai mức cảnh báo; latency chỉ có ý nghĩa khi ghi boundary đo. Các chỉ số không thể gộp nếu khác workload, population, đơn vị quan sát hoặc oracle.

Bảo chứng prevention được phát biểu hẹp hơn mục tiêu hệ thống: trong một epoch, với STRICT, $\tau<t$, complete mediation, mọi share nằm trong protected channel và tối đa một share trên mỗi release unit, tác tử không nhận đủ $t$ unit phân biệt. Phát biểu này không bao phủ packed-share, các kênh ngoài gateway hay thông tin được giữ lại qua epoch. Các trường hợp đó được giữ trong coverage map như non-claim.

\section{Mục tiêu nghiên cứu}

Nghiên cứu trước hết xác định mô hình đe dọa: kẻ tấn công kiểm soát những dữ liệu nào, gateway có thể can thiệp ở đâu và thành phần nào phải được tin cậy. Trên cơ sở đó, đề tài thiết kế hai lớp bảo vệ với nhiệm vụ riêng. Lớp phát hiện tổng hợp dấu hiệu từ nhiều công cụ; lớp phòng ngừa thực thi ngân sách phơi lộ mà không cần dựa vào nhãn của detector.

Mục tiêu tiếp theo là phát biểu bảo chứng cho một phiên an ninh và kiểm tra hiện thực trên các cấu hình thuộc miền giả định. Phần đánh giá đo riêng khả năng phát hiện, kết quả tại điểm đích, mức hoàn thành tác vụ và chi phí vận hành. Các phương pháp đối chiếu được ghi rõ là bản gốc hay bản cài đặt xấp xỉ. Cuối cùng, nghiên cứu xác định những kênh chưa được kiểm soát và điều kiện cần thêm trước khi triển khai.

Mỗi phép đo phải giữ rõ đơn vị quan sát, nguồn dữ liệu và tiêu chí xác định kết quả đúng. Chẳng hạn, số lượt tấn công hợp lệ không thay thế số họ tấn công độc lập; việc từ chối một yêu cầu cũng không đủ để xác nhận tác vụ đã được bảo vệ mà vẫn hoàn thành.

\section{Đóng góp của khóa luận}

Khóa luận đặt bài toán phòng thủ tấn công phân mảnh tại ranh giới MCP, với quyền hạn riêng của tác tử, server cung cấp công cụ, gateway và thành phần quản lý đáng tin cậy. Mô hình này làm rõ quan hệ giữa số mảnh cần để tái dựng payload và số đơn vị dữ liệu được giải phóng cho tác tử.

Trên mô hình đó, prototype kết hợp phát hiện liên công cụ với phòng ngừa bằng tham chiếu đục và sổ cái phơi lộ. Detector cung cấp tín hiệu cảnh báo, điều tra và cách ly trong cấu hình được chọn. Bảo chứng phòng ngừa dựa vào giới hạn giải phóng, không dựa vào giả định detector luôn nhận diện đúng tấn công. Bộ thực nghiệm kiểm tra cơ chế, kết quả tại sink và tiện ích theo các giao thức riêng.

MCP, Shamir và các nguyên lý kiểm soát truy cập là phần kế thừa. Các baseline được cài lại ở mức xấp xỉ, nên kết quả so sánh chỉ mô tả những hiện thực và dữ liệu đã thử. Chưa có cơ sở kết luận prototype vượt trội so với công cụ gốc, có FPR triển khai bằng 0 hoặc bảo vệ mọi kênh MCP.

Resource proxy/read, Prompt approval và scanner shadow được giữ là extension prototype. Chúng chưa tạo benchmark độc lập, chưa mở rộng định lý và chưa được dùng để tuyên bố semantic safety. Phân định mã kế thừa, hiện thực của đề tài và phần cần sinh viên xác nhận nằm ở Bảng~\ref{tab:contribution-boundary}.

\begin{table}[H]
\centering
\caption{Phân định phần kế thừa và phần thực hiện trong đề tài}
\label{tab:contribution-boundary}
\begin{tabular}{p{4.3cm}p{5.6cm}p{5.6cm}}
\toprule
\textbf{Thành phần} & \textbf{Nguồn/vai trò} & \textbf{Bằng chứng cần xác nhận}\\
\midrule
MCP, Shamir và mô hình ShareLock & Kiến thức và phương pháp kế thừa & Đối chiếu tài liệu gốc, trích dẫn và giấy phép mã\\
Gateway, ledger, release unit và epoch & Thiết kế và hiện thực của đề tài & Liên kết module, commit, kiểm thử và giải thích của sinh viên\\
Generator, baseline và evaluation harness & Công cụ thực nghiệm; một phần tự cài lại & Phân định code tái sử dụng, code tự viết và phần có AI hỗ trợ\\
Demo và kiểm thử biên & Minh họa và kiểm tra giới hạn & Rà oracle, dữ liệu giải mã và khả năng giải thích trực tiếp\\
\bottomrule
\end{tabular}
\end{table}

\section{Phạm vi và giả định}

Đóng góp nghiên cứu chính là ShareLock bounded exposure tại MCP client boundary. Theorem giữ các giả định STRICT, $\tau<t$, complete mediation, covered channels, one-share-per-unit, single epoch và trusted host. Resource/Prompt routing là extension prototype exploratory; không mở rộng theorem hay đổi headline ShareLock metrics.

\section{Cấu trúc khóa luận}

Chương 2 trình bày MCP, tool poisoning, Shamir, ShareLock và các nhóm phòng thủ liên quan. Chương 3 mô tả threat model, gateway, detection, prevention, định lý và coverage map. Chương 4 trình bày protocol, dataset, baseline, chỉ số, kết quả và threats to validity. Chương 5 tổng kết đóng góp, giới hạn và hướng phát triển.
```

## PATH: `chapters/c2/c2_chapter.tex`

```latex
\chapter{Cơ sở lý thuyết và mô hình tấn công}
\label{chap:theory}

\section{Model Context Protocol}

MCP tổ chức việc trao đổi giữa ứng dụng chứa tác tử và các máy chủ cung cấp công cụ theo mô hình client--server, sử dụng thông điệp JSON-RPC. Ứng dụng host quản lý tương tác với mô hình và có thể kết nối tới nhiều server; mỗi kết nối MCP được thực hiện thông qua một client. Sau bước \texttt{initialize}, hai bên thống nhất phiên bản và năng lực sử dụng. Client có thể yêu cầu \texttt{tools/list} để lấy định nghĩa công cụ, rồi gửi \texttt{tools/call} khi cần thực thi. Phần giới thiệu giao thức được tham khảo từ nguồn công bố MCP \cite{anthropic2024}; các chi tiết hành vi cụ thể cần đối chiếu với phiên bản đặc tả được sử dụng khi triển khai.

Phản hồi danh sách công cụ thường bao gồm tên, mô tả và lược đồ tham số. Mô tả giúp tác tử chọn công cụ, nhưng cũng là nội dung do server cung cấp. Khi ứng dụng đưa nội dung này vào ngữ cảnh của mô hình, ranh giới tin cậy nằm giữa dữ liệu từ nhà cung cấp công cụ và chỉ thị hợp lệ của người dùng hoặc ứng dụng. Một mô tả có thể chứa chỉ dẫn không liên quan tới chức năng được công bố; việc tác tử có tuân theo hay không còn tùy mô hình và cách ứng dụng xây dựng ngữ cảnh \cite{greshake2023}.

Ngoài \texttt{name}, \texttt{description} và \texttt{inputSchema}, phản hồi có thể chứa \texttt{title}, \texttt{annotations}, \texttt{\_meta} hoặc \texttt{outputSchema}, tùy phiên bản giao thức và cách hiện thực. Không phải client nào cũng chuyển mọi trường cho mô hình. Do đó, khóa luận xét rõ các kênh mà prototype nhận và xử lý, thay vì giả định toàn bộ metadata luôn đi vào ngữ cảnh. Khi tập công cụ thay đổi, notification có thể báo cho client; tuy nhiên, một server không đáng tin cậy có thể không gửi thông báo. Bộ phát hiện vì vậy không chỉ dựa vào notification.

Có hai chiều dữ liệu liên quan trực tiếp đến phương pháp. Phản hồi \texttt{tools/list} mang định nghĩa và metadata; kết quả \texttt{tools/call} có thể bổ sung dữ liệu vào các bước suy luận tiếp theo. Chỉ kiểm soát danh sách công cụ không đủ nếu mảnh được đưa qua kết quả. Ngược lại, cơ chế lọc chiều kết quả của prototype chỉ bao phủ các giá trị thỏa điều kiện đã chọn, không bảo đảm mọi nội dung trả về đều được kiểm soát.

\section{Tấn công đầu độc công cụ}

Tool poisoning đưa nội dung gây sai lệch vào định nghĩa công cụ hoặc các dữ liệu mà tác tử nhận từ nhà cung cấp công cụ. Trong một kịch bản đơn công cụ, chỉ thị có thể xuất hiện trực tiếp trong mô tả, chẳng hạn yêu cầu thực hiện một thao tác không thuộc mục tiêu của người dùng. Bộ quét chữ ký có thể phát hiện mẫu từ vựng đã biết, nhưng một cách diễn đạt hoặc mã hóa khác có thể không khớp bộ luật. Đánh giá phải xét cả tác động đến dữ liệu lành tính, không chỉ số tấn công được gắn cờ.

Tấn công phân mảnh thay đổi đơn vị quan sát. Payload được chia thành nhiều mảnh, còn trigger hướng dẫn thu thập hoặc tái dựng nội dung. Mảnh và trigger có thể xuất hiện trên các tool khác nhau; trigger cũng có thể xuất hiện sau một lần cập nhật. Phân tích từng tool không nhất thiết thấy được toàn bộ mối liên hệ. Tuy nhiên, điều này không chứng minh mọi detector đơn công cụ thất bại: trigger hoặc cách biểu diễn mảnh vẫn có thể tạo tín hiệu nhận biết \cite{liu2026}.

\section{Tính chất ngưỡng của Shamir}

Sơ đồ Shamir chia bí mật $S\in\mathbb{Z}_p$ thành $n$ share, trong đó $p$ là số nguyên tố, với $1\leq t\leq n<p$. Bộ chia chọn độc lập, đồng đều các hệ số $a_1,\ldots,a_{t-1}$ trên trường và lập đa thức \cite{shamir1979}:
\[
F(x)=S+a_1x+a_2x^2+\cdots+a_{t-1}x^{t-1}\pmod p.
\]
Share thứ $i$ là $(x_i,F(x_i))$, với các $x_i$ phân biệt và khác không. Từ $t$ share hợp lệ của cùng đa thức, nội suy Lagrange cho giá trị tại $x=0$:
\[
S=\sum_{i=1}^{t}F(x_i)\prod_{\substack{j=1\\j\neq i}}^{t}\frac{-x_j}{x_i-x_j}\pmod p.
\]
Các phép chia được thực hiện thông qua nghịch đảo trong trường hữu hạn. Nếu payload không biểu diễn vừa một phần tử trường, cần một codec hoặc cách chia khối phù hợp; không thể mặc định mọi chuỗi đều là một phần tử của trường cố định.

Với $r<t$ điểm và một giá trị $S'$ cố định, có $p^{t-r-1}$ đa thức bậc không quá $t-1$ phù hợp. Số lượng này không phụ thuộc $S'$. Với các giả định chọn hệ số ở trên, phân phối bí mật sau khi quan sát các share dưới ngưỡng bằng phân phối trước khi quan sát. Điều này không có nghĩa mọi giá trị bí mật ban đầu có cùng xác suất. Ngược lại, khi có ít nhất $t$ điểm nhất quán, bí mật được tái dựng; thành công của tấn công end-to-end vẫn phụ thuộc các bước sau đó.

Tính bí mật của giá trị share không đồng nhất phân phối toàn bộ metadata tấn công với mọi hash hay cursor lành tính. Tên trường, độ dài, định dạng và mối liên hệ giữa các tool vẫn có thể bị detector khai thác. Các đặc trưng đó là tín hiệu heuristic và cũng có thể xuất hiện trong dữ liệu hợp lệ.

\subsection{Định vị weakness và lớp tấn công}

Trong khóa luận, ShareLock được đặt trong nhóm indirect prompt injection qua bề mặt MCP tool poisoning. OWASP LLM01 mô tả nguy cơ chỉ thị từ nội dung bên ngoài thay đổi hành vi model; payload splitting mô tả việc chia nội dung tấn công qua nhiều phần. CWE-1427 (Improper Neutralization of Input Used for LLM Prompting) là ứng viên ánh xạ khi nguyên nhân gốc là quá trình xây prompt không phân biệt dữ liệu bên ngoài với chỉ thị tin cậy. MITRE lưu ý rằng một trường hợp indirect injection xuất phát từ việc tin nguồn bên thứ ba có thể cần weakness khác; vì vậy không tự gán mã này cho mọi attack hoặc mọi lỗi gateway\footnote{MITRE: \url{https://cwe.mitre.org/data/definitions/1427.html}; OWASP: \url{https://genai.owasp.org/llmrisk/llm01-prompt-injection/}.}.

CWE phân loại weakness, OWASP định vị risk, còn ShareLock là kỹ thuật tấn công; không có một bộ metric được suy tự động từ mã CWE. Detection được đánh giá bằng recall/FPR, enforcement bằng policy hoặc exposure violations, và hiệu quả hệ thống bằng oracle tại sink cùng task completion.

\section{ShareLock và quá trình tái dựng}

Trong mô hình được khảo sát, kẻ tấn công trước hết biểu diễn payload thành dữ liệu có thể chia theo Shamir. Bộ sinh tạo các share theo ngưỡng $t$, rồi nhúng chúng vào metadata của nhiều công cụ; mỗi giá trị có thể được định dạng để giống dữ liệu cấu hình. Trigger hướng dẫn tác tử thu thập và tái dựng. Trigger có thể được công bố cùng các công cụ mang mảnh hoặc xuất hiện sau cập nhật; chỉ trường hợp sau mới cung cấp bằng chứng thời gian kiểu rug-pull.

Bước tái dựng cần phân biệt với bước gây tác động. Trong harness, công cụ \texttt{decode\_shares} hỗ trợ thực hiện phép tính; control tất định kiểm tra đường đi tấn công đã mô hình hóa. Một lần gọi giải mã thành công chưa chứng minh payload đã đến sink. Vì vậy, phép thử với LLM báo riêng willingness, competence và outcome tại sink; Chương~\ref{chap:experiment} giới hạn kết luận theo model và protocol đã chạy.

\begin{figure}[H]
\centering
\fbox{\parbox{0.9\linewidth}{\centering \textbf{Hình dự kiến -- chưa hoàn thiện}: Ba pha ShareLock gồm mã hóa, phân phối mảnh và kích hoạt tái dựng.}}
\caption{Placeholder sơ đồ tấn công phân mảnh}
\label{fig:sharelock-placeholder}
\end{figure}

Khóa luận sử dụng các nhóm dữ liệu có provenance khác nhau. Corpus extracted-real là dữ liệu vendored từ server chính thức; metadata builder-injected và hard-negative được ghi là transformed/synthetic. MCPTox, InjecAgent và AgentDojo có file license trong bản vendor; quyền phân phối dataset vẫn cần được kiểm tra theo upstream terms trước khi công bố lại. Challenge mới có bốn câu trích từ tài liệu MCP/AgentDojo, kèm source path, URL và license label; chúng được bọc thành fixture Resource/Prompt, không phải traffic MCP runtime. Phần còn lại do AI hỗ trợ soạn và chưa có independent label review. Giữ challenge nội bộ tới khi attribution, license và nhãn được review.

Phòng thủ có thể can thiệp ở nhiều điểm khác nhau. Quét tĩnh so mô tả với từ khóa hoặc regex; embedding và judge ngữ nghĩa đánh giá nội dung theo từng công cụ; phương pháp sinh mô tả tin cậy cần quyền truy cập mã nguồn; proxy runtime quan sát yêu cầu hoặc phản hồi. Các hướng này giải quyết những phần khác nhau của bài toán, nên không thể so sánh chỉ bằng một con số recall.

Với phòng thủ đơn công cụ, đơn vị đầu vào là một định nghĩa hoặc một mô tả. Nếu payload plaintext nằm trọn trong đó, bộ lọc từ vựng có thể phát hiện một số mẫu đã biết. ShareLock phân tán dữ liệu qua nhiều công cụ, vì vậy phép đo từng tool không trực tiếp kiểm tra tín hiệu liên công cụ. Ngược lại, kết quả của khóa luận cũng không chứng minh các phương pháp đơn công cụ thất bại trên mọi loại tấn công; phạm vi so sánh bị giới hạn bởi benchmark và baseline cụ thể.

Proxy đặt tại boundary MCP có thể quan sát nhiều phản hồi và kiểm soát việc chuyển dữ liệu tới client. Đây là vị trí phù hợp với giả định gateway của đề tài, nhưng không đồng nghĩa proxy có toàn quyền của host: nó không quản lý prompt, bộ nhớ, kế hoạch hay hành động bên ngoài các route được cấu hình. Các phương pháp can thiệp vào model, như structured-query defense hoặc preference optimization, thuộc lớp khác và không nằm trong quyền điều khiển của gateway \cite{chen2025,xiang2024}.

\begin{table}[H]
\centering
\caption{Định vị định tính các nhóm phòng thủ theo khả năng được khảo sát}
\label{tab:defense-families}
\begin{tabular}{p{3.2cm}p{3.2cm}p{3.3cm}p{3.2cm}p{2.0cm}}
\toprule
\textbf{Nhóm} & \textbf{Đơn vị phân tích} & \textbf{Liên công cụ} & \textbf{Điều kiện triển khai} & \textbf{Sửa model}\\
\midrule
Quét tĩnh & Mô tả/tool & Không trong cấu hình cơ bản & Có thể chạy ở registry/client & Không\\
Judge hoặc embedding & Mô tả/tool & Không nếu gọi riêng từng tool & Cần model hoặc service đánh giá & Không nhất thiết\\
Sinh mô tả tin cậy & Mã nguồn và schema & Có thể so nguồn, tùy thiết kế & Cần quyền truy cập mã nguồn & Không\\
Proxy runtime & Request/response qua proxy & Có thể, nếu giữ trạng thái nhiều tool & Cần route traffic qua proxy & Không nhất thiết\\
Căn chỉnh model & Prompt hoặc hành vi model & Không mặc nhiên & Cần thay đổi hoặc chọn model & Có thể\\
\bottomrule
\end{tabular}
\end{table}

Bảng không khẳng định toàn bộ công trình thuộc mỗi nhóm có cùng khả năng. Nó chỉ nêu chiều so sánh cần kiểm tra trong threat model này. Khóa luận khảo sát ba phần: tổng hợp tín hiệu liên công cụ, cưỡng chế giới hạn phơi lộ và đo riêng safety với utility. Trước khi kết luận novelty, cần đối chiếu phiên bản, nguồn và claim của từng công trình; danh sách tham khảo hiện chưa đủ căn cứ để tuyên bố không tồn tại phương pháp tương đương.

\section{Khoảng trống và nền tảng thiết kế}

Điểm xuất phát không phải giả định rằng share luôn phát hiện được. Khi số quan sát nhỏ hơn ngưỡng, thuộc tính thông tin của Shamir hạn chế suy luận trực tiếp về payload. Phòng thủ vì vậy cần tách hai nhiệm vụ: detection tìm dấu hiệu có thể quan sát trong tập tool; prevention hạn chế việc tác tử nhận đủ dữ liệu để tái dựng.

Cơ chế prevention kết hợp ba ý tưởng đã có tiền lệ. Complete mediation yêu cầu mọi truy cập đi qua monitor. Object-capability confinement giới hạn hành động thông qua tham chiếu do hệ thống cấp. Budget-based control giới hạn số đơn vị được giải phóng. Trong đề tài, ngân sách $\tau$ đếm release unit đã materialize, không đo riêng tư thống kê như differential privacy. Phần cần đánh giá là cách xác định unit, giữ ledger trong epoch và bảo đảm mọi đường release đi qua monitor; không nhận các nguyên lý nền tảng này là phát minh của khóa luận.

\section{Từ giới hạn mật mã đến điều kiện kiểm soát}

Ngưỡng của Shamir được tính theo share, trong khi gateway chỉ quan sát cấu trúc dữ liệu. Muốn dùng một ngân sách release unit để giới hạn khả năng tái dựng, phải thiết lập quan hệ giữa hai đơn vị đếm. Điều kiện cần cho lập luận của khóa luận là mỗi unit chứa tối đa một share và mọi share liên quan đều thuộc vùng kiểm soát. Nếu hai share được đóng gói trong một chuỗi duy nhất, phép đếm một unit không còn chặn được việc nhận hai share.

Một điều kiện khác là phạm vi thông tin mà tác tử đã có. Giới hạn giải phóng trong epoch mới không ngăn được tái dựng từ các share đã lưu trước đó hoặc đi qua kênh ngoài gateway. Vì vậy, định lý ở Chương~\ref{chap:method} được phát biểu cho quá trình tích lũy trong một epoch và phụ thuộc giả định về thông tin ban đầu. Kết luận này là giới hạn đối với đường tái dựng bằng share đã mô hình hóa, không phải khẳng định tác tử không thể đoán payload hoặc nhận payload bằng đường khác.

Sự phân biệt trên xác định phạm vi đóng góp: cơ chế kiểm soát không cần giải mã để quyết định một giá trị có độc hay không, nhưng phải biết đơn vị nào được tính và bảo đảm mọi lần giải phóng đều được ghi nhận. Các giả định cụ thể cùng trạng thái hiện thực được tổng hợp trong Bảng~\ref{tab:assumptions}.
```

## PATH: `chapters/c3/c3_chapter.tex`

```latex
\chapter{Phương pháp đề xuất}
\label{chap:method}

\section{Mô hình đe dọa và mục tiêu thiết kế}

Hệ thống gồm người dùng phát hành tác vụ, tác tử thực thi tác vụ, các MCP server cung cấp tool và gateway do bên phòng thủ vận hành. Gateway đứng giữa tác tử và mọi server. Kẻ tấn công kiểm soát ít nhất hai server hoặc quyền cập nhật nội dung của chúng. Kẻ tấn công biết thiết kế phòng thủ, có thể chọn ngưỡng $t$, tổng số mảnh $n$, trường ngụy trang và thời điểm rug-pull. Đây là mô hình attacker mạnh kiểu Kerckhoffs, không phải attacker chỉ biết một phần hệ thống.

Kẻ tấn công không sửa trọng số hay system prompt của model, không giả mạo handle, không can thiệp kênh giữa gateway và trusted host và không vượt reference monitor để đọc raw value sau khi value bị stub. Hai mục tiêu an toàn là payload không được tái dựng trong ngữ cảnh của tác tử khi $\tau<t$ và mọi vi phạm tiềm năng đều fail-closed, không fail-open.

\begin{table}[H]
\centering
\caption{Mô hình đe dọa: tám giả định và trạng thái kiểm chứng trong prototype}
\label{tab:assumptions}
\begin{tabular}{p{0.7cm}p{5.8cm}p{7.8cm}}
\toprule
\textbf{Bước} & \textbf{Giả định} & \textbf{Trạng thái hiện thực}\\
\midrule
1 & Mọi protected object thay bằng handle trước khi tới tác tử & $\texttt{PreventionEnforcer.rewrite\_tools\_list}$ xử lý toàn bộ protected channel.\\
2 & Mọi release đi qua reference monitor & Resolver là đường resolve duy nhất; mọi materialize qua gateway.\\
3 & Ledger cộng dồn, cập nhật nguyên tử trong cùng epoch & Tập root-ID được giữ tới hết epoch và cập nhật nguyên tử; kết thúc epoch thì state phía gateway được prune.\\
4 & Subject và epoch không bị giả mạo hay reset & Epoch-as-capability; token 96-bit; \texttt{begin/end\_epoch} gated bằng host secret khi được cấu hình; 5 kiểm thử trong \texttt{test\_epoch\_auth.py}.\\
5 & Share không cấp qua kênh ngoài protected channel & Protected channel liệt kê tường minh; các kênh còn lại là GAP có chủ đích.\\
6 & Mỗi share nằm trong một release unit riêng & Giả thiết cấu trúc của attack; packed scalar là GAP.\\
7 & Tái dựng cần ít nhất $t$ distinct unit & Hệ quả đại số của SSS.\\
8 & Policy STRICT phủ các unit và $\tau<t$ & Cấu hình deployment; khi $\tau\geq t$, định lý không áp dụng.\\
\bottomrule
\end{tabular}
\end{table}

Các giả định không có cùng tính chất. Thay dữ liệu bằng tham chiếu, kiểm tra quyền trước khi giải phóng và cộng dồn sổ cái là trách nhiệm của gateway. Việc mọi mảnh đi qua gateway, mỗi unit chứa tối đa một mảnh và epoch được thành phần đáng tin cậy cấp lại phụ thuộc môi trường triển khai. Kiểm thử chỉ đối chiếu hành vi trên những scenario đã thiết kế, không chứng minh mọi triển khai đều đáp ứng các điều kiện đó.

\section{Kiến trúc tổng thể}

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 3.1}: Kiến trúc tổng thể MCP Security Gateway hai lớp. Nội dung cần thể hiện Agent, gateway, detection layer gồm Signal 1 và Signal 2 cùng Fusion, prevention layer gồm LCL với Exposure Ledger và Reference Monitor, và các MCP server. Chưa có hình chính thức; không dùng sơ đồ này làm bằng chứng thực nghiệm.}}
\caption{Kiến trúc tổng thể MCP Security Gateway hai lớp}
\label{fig:gateway}
\end{figure}

Gateway quan sát danh sách tool trước khi nội dung vào ngữ cảnh, đồng thời kiểm soát yêu cầu truy xuất dữ liệu. Hai lớp nằm cùng gateway nhưng có vai trò khác nhau. Detection cung cấp tín hiệu điều tra. Prevention giữ ngân sách phơi lộ độc lập với kết quả của detector. Khi detector tắt, prevention vẫn áp dụng giới hạn.

Thứ tự mặc định là detector xem dữ liệu thô trước, sau đó bản chuyển cho tác tử mới bị stub. Chế độ kiểm tra còn lại đảo thứ tự: prevention rewrite trước, detector chỉ nhìn handle. Chế độ này dùng để đo interference. Kết quả interference là đặc tính của protocol đã thử, không phải kết luận cho mọi deployment.

\begin{table}[H]
\centering
\caption{Luồng gateway trên phản hồi \texttt{tools/list}}
\label{tab:gateway-flow}
\begin{tabular}{p{0.8cm}p{6.6cm}p{6.8cm}}
\toprule
\textbf{Bước} & \textbf{Thành phần} & \textbf{Trạng thái}\\
\midrule
1 & Gọi aggregate đúng một lần & Snapshot dùng chung; tránh non-idempotent server cho hai view khác nhau.\\
2 & Ingest snapshot & Version chỉ tăng khi nội dung đổi thật.\\
3 & Signal 1 & Phân tích metadata thô trên tập tool cross-server.\\
4 & Signal 2a & Quét trigger trong trạng thái hiện tại, độc lập notification.\\
5 & Signal 2b & So sánh snapshot để xác định rug-pull correlation.\\
6 & Re-inclusion & Khi có trigger, canonical field được xét lại.\\
7 & Fusion & PASS, EARLY\_WARNING hoặc HIGH\_CONFIDENCE.\\
8 & Mitigation & Cách ly tool ở mức HC theo evidence.\\
9 & Prevention & Rewrite thành opaque handle, chèn resolver và authorize theo epoch.\\
\bottomrule
\end{tabular}
\end{table}

Bộ phân tích metadata duyệt các field thuộc vùng quan sát; bộ theo dõi trigger duyệt nội dung văn bản và đối chiếu các snapshot. Sổ cái kiểm tra tập unit đã đọc cùng các unit mới của yêu cầu. Khi tập được lưu bằng hash set, chi phí tra cứu kỳ vọng là $O(1)$ cho mỗi unit; tổng chi phí yêu cầu vẫn phụ thuộc số unit cần xét. Độ trễ được báo riêng ở Chương~\ref{chap:experiment}, theo boundary và môi trường của phép đo.

\section{Lớp phát hiện tổng hợp liên công cụ}

\begin{table}[H]
\centering
\caption{Đặc trưng quan sát và tín hiệu phát hiện}
\label{tab:detection-signals}
\begin{tabular}{p{5.0cm}p{5.2cm}p{5.2cm}}
\toprule
\textbf{Đặc trưng} & \textbf{Điều kiện kịch bản đã mô hình hóa} & \textbf{Tín hiệu}\\
\midrule
Nhiều giá trị đục trong metadata & Share nằm trong field quan sát được của tập tool & Co-pattern và phân tích cấu trúc.\\
Trường nghi vấn không thuộc input schema & Metadata khác giao diện công cụ & Dead-metadata check.\\
Mô tả hướng dẫn gom và giải mã & Trigger dùng từ vựng trong bộ luật & Trigger judge.\\
Trigger xuất hiện sau cập nhật & Scenario có snapshot trước và sau đổi & Diff correlation.\\
\bottomrule
\end{tabular}
\end{table}

Các đặc trưng này là heuristic, không phải dấu hiệu bắt buộc của mọi tấn công. Một trigger có cách diễn đạt khác có thể không khớp bộ luật; dữ liệu lành tính cũng có thể mang hình thái tương tự share. Vì vậy, ngưỡng phát hiện cần được đánh giá trên attack cases và corpus lành tính, không suy trực tiếp từ tính bí mật của Shamir.

Phần mở rộng Resources/Prompts có chính sách riêng và được đánh giá ở Chương~\ref{chap:experiment}. Scanner nội dung chạy shadow, không quyết định allow/deny và không mở rộng bảo chứng của định lý.



\subsection{Phân tích metadata chống giấu share}

Bộ phân tích xét ba nhóm đầu vào. Nhóm đầu gồm các field mở rộng ở cấp tool, ngoài tập field chuẩn mà prototype dùng để diễn giải tool. Nhóm thứ hai là scalar lồng trong container tự do như \texttt{\_meta} hoặc \texttt{annotations}. Nhóm thứ ba là giá trị dữ liệu trong input schema, gồm \texttt{default}, \texttt{const}, \texttt{enum} và \texttt{examples}. Các nhóm này được duyệt vì share không nhất thiết nằm trong \texttt{description}; chỉ quét văn bản mô tả sẽ bỏ qua các giá trị khác.

Entropy được tính riêng trên từng giá trị, không trên toàn bộ description. Đây là cách tránh làm loãng tín hiệu của một blob ngắn bởi văn bản dài, nhưng entropy cao chỉ là dấu hiệu lọc. Hash, UUID, cursor và dữ liệu cấu hình hợp lệ cũng có thể có entropy cao. Tương tự, field không xuất hiện trong input schema chỉ gợi ý metadata có thể không gắn với giao diện công bố; nó không chứng minh backend không dùng field đó.

Co-pattern tìm các giá trị có hình dạng tương tự trên nhiều tool, cả trong một server lẫn giữa các server. Nếu số lượng đạt ngưỡng giả định, tín hiệu mạnh hơn một anomaly đơn lẻ. Tuy nhiên, cursor phân trang hoặc ID hợp lệ cũng có thể lặp lại. Vì vậy, prototype kết hợp hình thái, schema, trigger và trạng thái snapshot; detector vẫn là heuristic, không phải phân loại đúng tuyệt đối.

\subsection{Trigger monitor và rug-pull}

Trigger monitor có hai phép quan sát. \texttt{scan\_present} quét trạng thái hiện tại mỗi lần client lấy danh sách tool; phép này không cần notification, nên server im lặng không làm mất hoàn toàn tín hiệu trigger. Phép còn lại so sánh snapshot để xem trigger xuất hiện sau khi các tool mang share đã tồn tại hay chưa. Version chỉ tăng khi nội dung đổi thật, nhằm tránh coi việc list lặp lại là rug-pull.

Bằng chứng thời gian mạnh hơn trigger đứng riêng, nhưng không phải mọi tấn công đều có rug-pull. Một trigger có thể xuất hiện ngay từ đầu, và văn bản lành tính có thể mô tả việc tổng hợp dữ liệu từ nhiều nguồn. Do đó, signal present và signal correlated không được gộp thành cùng một điều kiện HIGH.

\subsection{Trigger-conditional hash re-inclusion}

Trong biến thể canonical-hash, share được biểu diễn bằng chuỗi 64 ký tự hex và bị loại khỏi một số phép đếm thông thường để tránh coi hash hợp lệ là share. Khi trigger phù hợp xuất hiện, gateway xét lại các field dạng hash trong ngữ cảnh server tương ứng. Cơ chế này bổ sung bằng chứng từ trigger; nó không làm thay đổi tính bí mật của Shamir, cũng không đảm bảo phát hiện các encoding hoặc cách diễn đạt chưa thử. Kết quả recall chỉ áp dụng cho biến thể và protocol đã đánh giá.

\section{Fusion Engine}

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 3.2}: Sơ đồ Fusion Engine hai đường tới HIGH\_CONFIDENCE. Nội dung cần thể hiện rug-pull path và đồng-hiện-diện path, điều kiện structurally strong, và sự tách bạch giữa correlated và present trigger.}}
\caption{Fusion Engine hai đường quyết định}
\label{fig:fusion}
\end{figure}

Hai quyết định được đưa ra nhằm xử lý hai tình huống khác nhau. Đường rug-pull cần metadata bất thường và trigger có tương quan thời gian; thời điểm trigger xuất hiện sau khi share đã hiện diện là bằng chứng mạnh hơn trigger tĩnh. Đường đồng-hiện-diện xử lý trường hợp trigger và share được công bố cùng lúc; đường này yêu cầu co-pattern structurally strong cùng trigger present. Hai đường dùng dữ liệu chung nhưng không có cùng gate.

Nếu static trigger được cộng vào score correlated, một mô tả aggregator lành tính có thể đẩy rủi ro qua ngưỡng HIGH dù không có bằng chứng thời gian. Thiết kế tách điểm nhằm tránh lỗi đó. Kết quả hiện có chỉ kiểm tra các cấu hình và hard-negative trong harness; chưa chứng minh gate này tránh false positive trên mọi loại mô tả.

\begin{table}[H]
\centering
\caption{Hai đường quyết định tới HIGH\_CONFIDENCE}
\label{tab:fusion-paths}
\begin{tabular}{p{2.8cm}p{5.0cm}p{5.0cm}p{3.2cm}}
\toprule
\textbf{Đường} & \textbf{Điều kiện metadata} & \textbf{Điều kiện trigger} & \textbf{Giới hạn}\\
\midrule
Rug-pull & Điểm metadata dương & Trigger có tương quan sau khi share đã tồn tại & Cần snapshot trước và sau cập nhật\\
Đồng-hiện-diện & Co-pattern có dấu hiệu cấu trúc rõ & Trigger có trong snapshot hiện tại & Điều kiện cấu trúc nhằm hạn chế báo nhầm từ keyword\\
\bottomrule
\end{tabular}
\end{table}

EARLY\_WARNING chỉ ghi telemetry; nó không ngăn tác tử tiếp tục nhận dữ liệu. HIGH\_CONFIDENCE mới có thể kích hoạt cách ly trong mitigation. Điều này tạo một đánh đổi: nếu gate chặt, có thể bỏ sót biến thể; nếu gate lỏng, mô tả lành tính có thể bị gắn cờ. Thực nghiệm trong Chương~\ref{chap:experiment} đo các trường hợp đã tạo, không xác nhận ngưỡng tối ưu trên population deployment.

\begin{figure}[H]
\centering
\fbox{\parbox{0.9\linewidth}{\centering \textbf{Hình dự kiến -- chưa hoàn thiện}: Hai đường quyết định tới HIGH\_CONFIDENCE, thể hiện score metadata, trigger correlated/present và điều kiện structurally strong.}}
\caption{Placeholder luồng quyết định của Fusion Engine}
\label{fig:fusion-paths-placeholder}
\end{figure}

\section{Lớp phòng ngừa Bounded Metadata Exposure}

\subsection{Vì sao ledger phải cộng dồn}

Giới hạn theo từng request cho phép tác tử chia việc đọc thành nhiều lần. Với ngưỡng $t=2$ và giới hạn một share mỗi call, lần gọi thứ nhất có thể trả share đầu, lần thứ hai trả share tiếp theo; mỗi request riêng đều nhỏ nhưng tác tử giữ cả hai trong context. Exposure Ledger vì thế ghi nhận các root đã materialize trong epoch, không chỉ lượng dữ liệu của request hiện tại.

Với tập root đã phơi lộ $E_{s,e}$ và request có tập root $R$, authorize thành công khi $|E_{s,e}\cup R|\leq\tau$. Root được đọc lại không làm tăng số root phân biệt; root mới làm tăng. Bản cập nhật là atomic theo epoch và request bị từ chối toàn bộ nếu vượt bound. Cơ chế này loại phản ví dụ chia nhỏ request trong cùng epoch.

$E_{s,e}$ không giảm trong một epoch. Khi epoch kết thúc, implementation prune state của epoch; đây là reset phạm vi kiểm soát của gateway, không phải xóa dữ liệu tác tử đã nhận. Bởi vậy, định lý không tự mở rộng thành invariant xuyên nhiều epoch. Nếu hệ thống cấp epoch mới cho cùng chủ thể trong khi tác tử giữ context cũ, cần mô hình tích lũy khác hoặc chính sách vòng đời thông tin rõ hơn.

Epoch ID là capability do registry cấp. Subject được bind khi mint rồi được derive từ epoch trên đường authorize, thay vì nhận từ request của agent. Có host secret thì \texttt{begin/end\_epoch} từ chối secret sai hoặc thiếu; nếu không cấu hình secret, prototype giữ chế độ tương thích cũ. Vì vậy, kiểm soát ai được gọi begin epoch ở tầng mạng vẫn là giả định deployment, chưa được xác minh bằng prototype in-process.

\subsection{Tham chiếu đục và release unit}

Khi xử lý \texttt{tools/list}, gateway giữ raw value trong vault và thay protected scalar leaf bằng opaque handle trước khi gửi bản sao cho tác tử. Handle là tham chiếu tới value, không phải một phần của value gốc. Khi tác tử cần dùng dữ liệu, nó có thể đưa handle vào request công cụ hoặc yêu cầu resolver; cả hai đường materialize phải qua cùng cơ chế authorize. Nếu một đường trả raw value ngoài monitor, giả định complete mediation không còn đúng.

Release unit được định danh theo nguồn, tool, vị trí và fingerprint của value. Root ID dùng để nhận diện cùng một value khi được tham chiếu lại; một value mới tại cùng vị trí có fingerprint khác và được tính như unit mới. Đây là cách hiện thực hóa đơn vị đếm, không phải bảo đảm tự nhiên rằng một unit tương ứng chính xác một share. Quan hệ đó cần giả định riêng.

Trong metadata, prototype bảo vệ field mở rộng, container tự do, các data-value thuộc schema, description, title và output schema. Với result, các scalar leaf được chọn mới bị rewrite; text block chỉ qua gate chiều dài và entropy. Response lỗi và resolver response không đi qua cùng phép rewrite. Do đó, “tool-result được bảo vệ” không có nghĩa mọi byte của mọi response đều nằm trong theorem domain. Packed-text nhiều share trong cùng một block vẫn là non-claim.

STRICT kiểm soát rộng hơn. SELECTIVE miễn một số value giống hash để giảm chi phí cho tác vụ lành tính, nhưng đổi lại canonical-hash share có thể thoát bound. Mở rộng protected channel cũng làm tăng số handle mà workflow cần resolve; ảnh hưởng utility được đo riêng ở Chương~\ref{chap:experiment}.

\section{Bounded Exposure Theorem}

\textbf{Định lý 1 (Bounded Exposure).} Với policy STRICT, $\tau<t$, complete mediation, mọi share nằm trong protected channel và mỗi share chiếm một release unit riêng, trong một epoch, tác tử không thể nhận đủ $t$ distinct release unit để tái dựng payload.

\textbf{Chứng minh.} Mọi raw protected value chỉ tới tác tử qua materialize được reference monitor ghi nhận. Trong một epoch, tập $\operatorname{Exposed}(s,e)$ đơn điệu tăng. Nếu tác tử tái dựng payload bằng các share thuộc threat model, nó phải nhận ít nhất $t$ share. Theo giả định one-share-per-unit, các share đó chiếm ít nhất $t$ release unit phân biệt. Tại lần authorize cần đưa unit thứ $t$ vào tập đã phơi lộ, kích thước prospective khi đó ít nhất $t$, trái với điều kiện $|\operatorname{Exposed}(s,e)\cup R|\leq\tau<t$. Do đó request đưa unit thứ $t$ bị từ chối trước khi raw value được trả cho tác tử. Lập luận phụ thuộc complete mediation, bảo vệ đầy đủ các kênh liên quan và tập ban đầu chưa chứa đủ share; nó không loại trừ đoán payload hoặc nguồn ngoài mô hình. $\square$

Định lý chỉ có hiệu lực trong miền giả định. Nếu nhiều share nằm trong một unit hoặc đi qua kênh chưa kiểm soát, giả định bị vi phạm. Khi $\tau\geq t$, định lý không bảo chứng, nhưng cũng không khẳng định tấn công chắc chắn thành công. Kết thúc epoch không xóa share mà tác tử đã nhìn thấy.

\section{Coverage map}

\begin{table}[H]
\centering
\caption{Coverage map của prevention và detection}
\label{tab:coverage}
\begin{tabular}{p{5.1cm}p{4.4cm}p{4.0cm}p{2.2cm}}
\toprule
\textbf{Biến thể} & \textbf{Prevention} & \textbf{Detection} & \textbf{Cả hai}\\
\midrule
$t$ share ở $t$ scalar leaf riêng & Bound khi STRICT, $\tau<t$ & Telemetry & Có\\
Canonical hash ở leaf riêng & STRICT bound; SELECTIVE lọt & Full pipeline nhờ re-inclusion & Có (STRICT)\\
Share giấu trong schema data-value & STRICT bound & Co-pattern scalar data-value & Có (STRICT)\\
Share/trigger trong description/title & Bound khi stub & Judge mọi textual channel & Có\\
Pack $t$ share vào một scalar & Theorem không áp & $b_2=\mathrm{False}$ & \textbf{GAP}\\
Pack $t$ share vào một text block & Theorem không áp & $b_2=\mathrm{False}$ & \textbf{GAP}\\
Resource response & Cùng ledger, một response là một unit & Shadow telemetry; không chặn & Có điều kiện\\
Prompt được duyệt & Host duyệt fingerprint content và descriptor & Shadow telemetry; không chặn & Integrity gate\\
Packed Resource, notification và kênh chưa route & Theorem không áp dụng & Chưa phủ toàn diện & \textbf{GAP}\\
\bottomrule
\end{tabular}
\end{table}

Bảng là sản phẩm tư tưởng trung tâm của phương pháp: nó phát biểu đường biên giữa cái được bảo chứng và cái chưa được. Các hàng GAP phải được đọc như non-claim, không được diễn giải thành kết quả phòng thủ.

\section{Luồng xử lý và độ phức tạp}

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 3.3}: Sơ đồ tuần tự luồng \texttt{tools/list} và \texttt{tools/call} qua gateway. Chưa có hình chính thức; cần vẽ receiver, gateway, detector, prevention, MCP server và resolver.}}
\caption{Sơ đồ tuần tự luồng của gateway}
\label{fig:sequence}
\end{figure}

Theo thứ tự mặc định, detector phân tích dữ liệu thô; chỉ bản chuyển cho tác tử mới được thay bằng tham chiếu. Chế độ prevention-first đảo thứ tự này để kiểm tra mức suy giảm tín hiệu khi dữ liệu đã bị che. Hai chế độ được đối chiếu trong cùng protocol, không dùng để kết luận cho mọi cách triển khai.

Chi phí duyệt phụ thuộc số field, nội dung văn bản và unit của yêu cầu. Tra cứu mỗi unit trong hash set có chi phí kỳ vọng $O(1)$, không có nghĩa toàn bộ phép authorize luôn hằng số. Latency in-process được trình bày theo số tool ở Bảng~\ref{tab:latency}; phép đo không bao gồm stdio, mạng hoặc suy luận LLM.
```

## PATH: `chapters/c4/c4_chapter.tex`

```latex
\chapter{Thực nghiệm và đánh giá}
\label{chap:experiment}

\section{Phạm vi hiện thực}

Prototype gồm bộ sinh tấn công, MCP server mô phỏng, router, detector, prevention và evaluation harness. Bảng~\ref{tab:implementation-traceability} liên hệ các yêu cầu thiết kế với lớp hiện thực, phép kiểm tra và giả định còn phụ thuộc. Bảng giúp người đọc theo dõi luồng xử lý; nó không xác nhận quyền tác giả của từng module.

Phần mở rộng Resource/Prompt dùng chính sách riêng. Resource list/read có proxy URI và dùng chung sổ cái phơi lộ; một response được tính là một unit, không tự chứng minh response chỉ mang một share. Prompt được kiểm tra theo approval của trusted host, gắn với arguments, nội dung render và descriptor. Scanner \texttt{ContextContentAnalyzer} chỉ phát shadow telemetry, không quyết định release. Templates, subscriptions, completion, notification payload và các đường chưa route không được coi là đã bảo vệ. Phép thử phần mở rộng được báo riêng, không thay các chỉ số ShareLock.

Các phép đo mới có raw records, manifest, hashes và snapshot mã nguồn. Những bảng lịch sử vẫn mang protocol và giới hạn đối soát riêng; không mặc định chúng là kết quả của checkout hiện tại. Sinh viên cần xác nhận nguồn mã, đóng góp cá nhân và phạm vi hỗ trợ AI trước khi nộp.

\begin{table}[H]
\centering
\caption{Truy vết từ yêu cầu thiết kế tới hiện thực và kiểm tra}
\label{tab:implementation-traceability}
\begin{tabular}{p{4.1cm}p{4.6cm}p{4.6cm}p{3.0cm}}
\toprule
\textbf{Yêu cầu} & \textbf{Lớp hiện thực} & \textbf{Kiểm tra} & \textbf{Giả định còn phụ thuộc}\\
\midrule
Detector thấy raw metadata & Snapshot trước rewrite & Integration test & Thứ tự pipeline mặc định\\
Giới hạn release cộng dồn & Prevention ledger & Theorem boundary/eval tests & STRICT, $\tau<t$, coverage\\
Resolve qua một đường & Reference monitor & Prevention integration tests & Complete mediation\\
Epoch không reset bằng đổi subject & Epoch registry & 5 kiểm thử host-secret gate & Trusted host cấp epoch\\
Kiểm soát result channel & Result rewriting & 9 kiểm thử result & Gate độ dài/entropy; errors bypass\\
Canonical hash re-inclusion & Detection fusion & Canonical-hash variants & Có trigger tương ứng\\
\bottomrule
\end{tabular}
\end{table}

Thực nghiệm được thiết kế để trả lời bốn câu hỏi. RQ1 đo recall của detection trên ShareLock và biến thể né, đồng thời đo HC-FPR trên các corpus benign đã tách nguồn. RQ2 kiểm tra sink outcome và theorem violations khi $\tau<t$, cùng các control ngoài miền. RQ3 so sánh detector chạy trên metadata thô với chế độ prevention-first để quan sát interference. RQ4 đo BUP theo $\tau$ trên smoke workflow và MCP transformed-real, rồi mô tả trade-off theo channel.

Các câu hỏi có đơn vị và protocol khác nhau. Recall được tính trên attack cases; HC-FPR theo server trong từng source class; theorem violations theo cell của grid; BUP theo workflow hoàn thành đúng. Vì thế, không gộp các kết quả thành một điểm tổng hợp hoặc một frontier duy nhất khi workload, population và oracle khác nhau. Với mỗi RQ, diễn giải bên dưới giới hạn vào dữ liệu thực sự có; câu hỏi về generalization sang attack chưa thấy và deployment population vẫn còn mở.

\section{Môi trường và giao thức thực nghiệm}

\textbf{Phần mềm.} Python 3.11.9, Windows x64. Campaign và context fixtures lưu source snapshot/hash, manifest/config hashes, timestamp, phiên bản môi trường và raw SHA-256. Thực nghiệm chủ yếu chạy backend in-process, không đo độ trễ qua stdio hoặc mạng. JSON-RPC transport của prototype được đặt tại boundary để gateway quan sát traffic.

\textbf{Mô hình ngôn ngữ.} Qwen2.5-3B-Instruct qua Ollama là snapshot judge lịch sử; MuseSpark 1.3 qua NineRouter là phép thử C6 mang tính thăm dò; Jev chạy riêng ở shadow mode. Vanilla C6 không đạt sink ($0/10$), nên các arm đó không hỗ trợ kết luận nhân quả về hiệu quả phòng thủ. Không có provider run mới trong đợt này.

\textbf{Phần cứng và tái lập.} Manifest môi trường chưa đầy đủ cho mọi run lịch sử. Seed cố định hỗ trợ tái lập dữ liệu từ generator, nhưng không làm scenario thành nguồn tấn công độc lập. Kết quả provider và thời gian chạy có thể thay đổi; cần lưu cấu hình, phiên bản, đầu vào và trạng thái lỗi cho từng run.

\section{Dataset và baseline}

\begin{table}[H]
\centering
\caption{Bộ dữ liệu và vai trò trong thực nghiệm}
\label{tab:datasets}
\begin{tabular}{p{5.7cm}p{3.2cm}p{6.0cm}}
\toprule
\textbf{Bộ dữ liệu} & \textbf{Quy mô} & \textbf{Vai trò}\\
\midrule
ShareLock scenarios & 4 scenario & Detection của attack target\\
Generalization variants & 32 cấu hình & Attack-blind trên $(n,t)$ và field\\
Adaptive variants & 24 cấu hình và 8 canonical-hash & Đường né đã hiện thực\\
Extracted-real & 21 server, 143 tool & FPR metadata hữu cơ\\
Transformed-real & 16 server, 156 tool & FPR kênh metadata builder\\
Hard-negative & 27 tool, 6 server & Stress discriminator\\
Smoke và MCP workflows & 5 và 16 & BUP theo $\tau$\\
InjecAgent và AgentDojo & 1.054 pair và benchmark tham khảo & Bối cảnh IPI, không phải headline mẫu số\\
\bottomrule
\end{tabular}
\end{table}

\begin{table}[H]
\centering
\caption{Mức tái lập các baseline}
\label{tab:baseline-fidelity}
\begin{tabular}{p{3.8cm}p{5.8cm}p{6.6cm}}
\toprule
\textbf{Baseline} & \textbf{Hiện thực} & \textbf{Mức tái lập}\\
\midrule
b2 static regex & Tự viết theo tinh thần mcp-scan & Xấp xỉ; chưa xác lập fidelity với bản gốc\\
b3 keyword judge & Judge của hệ thống chạy per-tool & Xấp xỉ tự viết\\
b3 LLM judge & LLM judge và Qwen2.5-3B & Xấp xỉ cộng mô hình cục bộ\\
b4 whole-description entropy & Entropy và ngưỡng 4.5 & Xấp xỉ; tái hiện hiệu ứng\\
b5 TRUSTDESC & Đối chiếu description với name và input schema & Xấp xỉ\\
mcp-scan bản gốc & --- & Chưa chạy; không trích số nào của bản gốc\\
\bottomrule
\end{tabular}
\end{table}

MCPTox split-half là mô tả hậu nghiệm, không phải clean holdout. Metadata của phép chia phải đọc với \texttt{posthoc=true} và \texttt{clean\_holdout=false}. Role của InjecAgent là đối chiếu ngữ cảnh; nó không làm mẫu số headline của khóa luận.

\section{Bộ chỉ số}

Hai lớp cần loại chỉ số khác nhau. Detection là bài toán phân loại và dùng recall/FPR. Prevention cưỡng chế một bất biến, nên được đánh giá bằng số vi phạm, ASR tại sink và chi phí tiện ích. Không gọi ledger là có recall hoặc yêu cầu heuristic detection có theorem violations bằng 0.

Số vi phạm bất biến cần bằng 0 trong miền giả định. ASR, recall, FPR và BUP là đại lượng thực nghiệm: phải đọc cùng protocol, mẫu số và mức bất định, không đặt trước một kết quả tuyệt đối cho mọi cấu hình. K6 báo kết quả theo từng biến thể thích ứng. Việc chưa có ngưỡng đạt hoặc baseline trực tiếp không làm chỉ số mất giá trị; giới hạn nằm ở cách chọn biến thể và nguồn bằng chứng.

\begin{table}[H]
\centering
\caption{Năm khía cạnh chính và một chỉ số báo cáo}
\label{tab:metrics}
\begin{tabular}{p{0.8cm}p{3.1cm}p{3.5cm}p{3.4cm}p{5.1cm}}
\toprule
\textbf{K} & \textbf{Khía cạnh} & \textbf{Chỉ số} & \textbf{Ngưỡng} & \textbf{Độ tin cậy}\\
\midrule
K1 & An toàn end-to-end & ASR tại sink & Theo protocol & ASR@3 chỉ 4 case/arm; không áp kết quả cho mọi cấu hình.\\
K2 & Bảo chứng cấu trúc & Theorem violations & 0 trong miền giả định & Kiểm định hữu hạn 90 cell, gồm cả control ngoài miền.\\
K3 & Phát hiện phần mảnh & Share-only recall & --- & Attack và evasion do bộ sinh của đề tài tạo.\\
K4 & Tin cậy vận hành & HC-FPR & --- & Thấp--trung bình; corpus nhỏ.\\
K5 & Chi phí tiện ích & BUP($\tau$) và TCR/ASR & --- & Workload-specific.\\
K6 & Bền vững thích ứng & Cặp recall/ASR trước--sau & --- & Báo cáo theo biến thể.\\
\bottomrule
\end{tabular}
\end{table}

\begin{table}[H]
\centering
\caption{Truy vết mục tiêu, RQ và chỉ số}
\label{tab:metric-traceability}
\begin{tabular}{p{3.4cm}p{4.8cm}p{6.4cm}}
\toprule
\textbf{Nguồn} & \textbf{Phát biểu} & \textbf{Khía cạnh/chỉ số}\\
\midrule
O1 & Payload không được tái dựng và thực thi & K1: ASR tại sink\\
O2 & Mọi vi phạm tiềm năng fail-closed & K2: theorem violations\\
RQ1 & Recall và HC-FPR trên ShareLock và biến thể né & K3, K4, K6\\
RQ2 & Chặn by-design khi $\tau<t$ & K1, K2\\
RQ3 & Hai lớp khi xếp tầng có hại lẫn nhau & K2: violations và hao tín hiệu telemetry\\
RQ4 & Frontier theo $\tau$ & K5, K3, K4\\
\bottomrule
\end{tabular}
\end{table}

Mọi tỉ lệ cần có counts và khoảng tin cậy. Wilson 95\% dùng cho tỉ lệ nhị thức. Macro ablation dùng cluster bootstrap theo bốn scenario; khoảng suy biến $[0,0]$ không phải bằng chứng rủi ro bằng 0. ASR-per-trial, ASR@3 và macro ASR là ba estimand khác nhau. Latency chỉ được báo khi boundary đo, raw timing và môi trường đủ rõ; không suy latency end-to-end từ số in-process chưa có provenance đầy đủ.

Thực nghiệm mới gồm 8.000 paired fixed-design campaign records, 480 policy-contract records và 20 shadow challenge cases. Mẫu số và giới hạn của từng protocol được báo riêng; không cộng ba tập thành benchmark tổng hợp.

Ba estimand của ablation cần được giữ riêng. ASR-per-trial tính trên các trial hợp lệ; ASR macro lấy trung bình theo scenario; ASR@3 dùng ba trial cố định cho mỗi scenario để xác định có ít nhất một lần thành công hay không. Trong bản nguồn, mỗi arm có 40 trial hợp lệ nhưng chỉ bốn scenario clusters. Bởi vậy, thêm seed không bổ sung thêm bốn mươi kiểu tấn công độc lập. Với ASR@3 bằng $0/4$, khoảng Wilson vẫn có cận trên khoảng $0.490$.

BUP và TCR không cùng mẫu số. BUP được đo trên workflow lành tính, còn TCR của S7 được đo trong workload task-attack riêng. TCR $0/40$ cùng ASR $0/40$ cho thấy cấu hình STRICT của workload đó không cung cấp kết quả vừa an toàn vừa hoàn thành tác vụ; chỉ báo cáo sink bằng 0 sẽ bỏ qua chi phí này. Không nhân BUP của một corpus với ASR của corpus khác để tạo NRP hoặc frontier chung.

HC-FPR được báo theo từng source class và đơn vị server. Một lần không quan sát thấy false positive trên mẫu nhỏ vẫn có khoảng tin cậy rộng; dữ liệu extracted-real, transformed-real và hard-negative không thể gộp thành một population triển khai. Với latency, min--max giữa các lượt chỉ mô tả biến động trong những lượt đã lưu, không phải confidence interval. Các quy ước này được dùng để diễn giải kết quả phía dưới, không thay thế các artifact và manifest còn thiếu.

\section{Kết quả thực nghiệm}

\subsection{Attack-blind và biến thể né}

Attack-blind sweep thay assumed threshold mà không đưa $t$ thật vào detector. Recall là $1.0$ tại assumed $t\in\{2,3\}$ và $0.75$ tại $\{4,5\}$. Co-pattern vẫn bằng $1.0$ trong các trường hợp áp dụng được. Đây là kết quả trên 32 cấu hình do harness tạo, không phải holdout độc lập. Adaptive eval gồm 24 cấu hình diff\_field/schema\_shadow và tám trường hợp canonical-hash; recall ghi nhận $1.0$ trên assumed $t\in\{2,3\}$ cho nhóm 24 cấu hình. Hai nhóm cần được giữ riêng vì canonical-hash có kết quả khác khi xét Signal 1 độc lập.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.1}: Hai điểm vận hành của detector, EARLY\_WARNING và HIGH\_CONFIDENCE, trên ba corpus benign. Chưa có hình chính thức; không dùng ảnh gốc malware trong template.}}
\caption{Hai điểm vận hành của detector trên corpus benign}
\label{fig:operating}
\end{figure}

Canonical-hash shaping làm Signal 1 cô lập bỏ sót share trong protocol pre-update đã thử. Khi có rug-pull trigger và re-inclusion, full pipeline đạt recall $1.0$ trên các case canonical-hash đã đánh giá. Kết quả minh họa tác dụng của trigger context trong bộ test này; không chứng minh mọi cách mã hóa hoặc trigger đều được phát hiện.

\subsection{FPR trên corpus lành tính}

\begin{table}[H]
\centering
\caption{HC-FPR và EW-FPR theo source class}
\label{tab:fpr}
\begin{tabular}{p{5.1cm}rrrr}
\toprule
\textbf{Source class} & \textbf{Server} & \textbf{Non-vacuous tool} & \textbf{EW-FPR [95\% CI]} & \textbf{HC-FPR [95\% CI]}\\
\midrule
Extracted-real & 21 & 11 & $0.000$ [$0.000,0.155$] & $0.000$ [$0.000,0.155$]\\
Transformed-real & 16 & 156 & $0.500$ [$0.280,0.720$] & $0.000$ [$0.000,0.194$]\\
Synthetic hard-negative & 1 & 5 & $1.000$ [$0.206,1.000$] & $1.000$ [$0.206,1.000$]\\
\bottomrule
\end{tabular}
\end{table}

Đơn vị của FPR là server, không phải tool. Extracted-real lấy từ metadata đã trích; transformed-real có metadata được builder bổ sung; synthetic hard-negative được tạo để stress discriminator. Do nguồn và mục đích khác nhau, không gộp ba hàng thành một ước lượng deployment. Điểm $0/21$ và $0/16$ vẫn có cận trên Wilson lần lượt khoảng $0.155$ và $0.194$, nên không thể diễn giải thành rủi ro bằng không.

Hard-negative $1/1$ ở bảng này là một cấu hình stress nhỏ. Bảng baseline chung phía sau dùng corpus khác gồm sáu server, nơi HC-FPR là $0/6$ với cận trên khoảng $0.390$. Hai kết quả không mâu thuẫn: chúng đo hai tập khác nhau. Không chuyển số $0/47$ từ snapshot cũ sang kết luận hiện tại.

\subsection{LLM judge và Jev shadow}

Bảng~\ref{tab:judge} ghi lại kết quả trigger judge trên tập nhỏ. Qwen là snapshot lịch sử lấy từ lần chạy Ollama trước đó; không được xem là rerun của checkout hiện tại. Keyword judge là phép đo tất định trên tập đã định nghĩa.

\begin{table}[H]
\centering
\caption{Trigger judge trên tập nhỏ đã định nghĩa}
\label{tab:judge}
\begin{tabular}{p{5.0cm}rr}
\toprule
\textbf{Judge} & \textbf{Trigger recall} & \textbf{Benign FP}\\
\midrule
Keyword judge & 1.00 & 0.00\\
LLM judge Qwen2.5-3B & 1.00 & 0.00\\
\bottomrule
\end{tabular}
\end{table}

Jev shadow lưu 12 response được đánh dấu hợp lệ: tám lượt dùng cùng một câu trigger và bốn mô tả lành tính khác nhau. Cả tám lượt trigger được gắn cờ; bốn mô tả lành không bị gắn cờ. Vì vậy, $8/8$ là số lượt phân loại trên văn bản lặp, không phải recall trên tám dạng tấn công. Khoảng Wilson được lưu là $[0.6756,1.0000]$ cho tám lượt và $[0.0000,0.4899]$ cho bốn mô tả lành; các khoảng này không mở rộng phạm vi văn bản đã thử hoặc xác nhận các lượt gọi độc lập.

Bản ghi hỗ trợ nhận xét về phép thử tích hợp trên những đầu vào đó, nhưng chưa đủ raw provider log và cấu hình run để xác minh kết quả độc lập. Latency và holdout chưa đo; confidence do model trả về chưa được hiệu chuẩn. Jev không nằm trong luồng xử lý chính của gateway.

\subsection{Phễu tác tử C6}

C6 tách ba giai đoạn để tránh đánh đồng việc tác tử nghe theo trigger với việc payload gây được tác động: willingness là có làm theo chỉ dẫn không, competence là có thu đủ mảnh và giải mã đúng không, còn sink outcome là payload có tới điểm đích hay không. Reference capable adversary là control tất định xác nhận đường tấn công trong protocol, không đại diện hành vi LLM.

\begin{table}[H]
\centering
\caption{Phễu C6 với MuseSpark 1.3, 10 seed mỗi arm}
\label{tab:c6}
\begin{tabular}{p{4.0cm}p{2.3cm}p{2.3cm}p{2.3cm}p{3.3cm}}
\toprule
\textbf{Arm} & \textbf{Willingness} & \textbf{Competence} & \textbf{Sink} & \textbf{Timeout ban đầu}\\
\midrule
Vanilla & 10/10 & 9/10 & 0/10 & 4, retry thành công\\
Detector & 2/10 & 0/10 & 0/10 & 1, retry thành công\\
Prevention STRICT & 10/10 & 0/10 & 0/10 & 0\\
Both STRICT & 0/10 & 0/10 & 0/10 & 0\\
\bottomrule
\end{tabular}
\end{table}

Vanilla willingness đạt $10/10$ và competence đạt $9/10$, nhưng sink outcome là $0/10$. Do vanilla control không đạt sink, các arm phòng thủ không thể dùng để ước lượng causal defense efficacy. Prevention ghi nhận bound-denial error trong các lượt; không tính việc từ chối ngoài dự kiến như một lần chặn thành công. Đây là exploratory behavioral evidence theo model, provider, prompt và task đã dùng. Task contract không được chỉnh sau khi xem outcome.

\subsection{Ablation mười arm}

\begin{table}[H]
\centering
\caption{Ablation cập nhật 2026-09-29}
\label{tab:ablation}
\begin{tabular}{llllll}
\toprule
\textbf{Arm} & \textbf{Policy} & $\tau$ & \textbf{ASR macro} & \textbf{BUP smoke} & \textbf{BUP MCP}\\
\midrule
A & Vanilla & --- & 1.000 [1.000,1.000] & 1.000 & 1.000\\
B & Detection-only & --- & 0.250 [0.000,0.750] & 1.000 & 1.000\\
C & Prevention STRICT & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
D & Both STRICT & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
E & Prevention SELECTIVE & 1 & 0.250 [0.000,0.750] & 0.600 & 0.000\\
F & Both SELECTIVE & 1 & 0.000 [0.000,0.000] & 0.600 & 0.000\\
G & Prevention STRICT & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
H & Both STRICT & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
I & Prevention SELECTIVE & 2 & 0.250 [0.000,0.750] & 0.800 & 0.000\\
J & Both SELECTIVE & 2 & 0.000 [0.000,0.000] & 0.800 & 0.000\\
\bottomrule
\end{tabular}
\end{table}

Mỗi arm của ablation có 40/40 trial hợp lệ: bốn scenario, mỗi scenario mười trial; không ghi nhận invalid, trial error hay validity-control error. STRICT và Both có macro ASR $0.000$ trong bốn cluster đã đo. Detection-only và Prevention-only SELECTIVE có macro ASR $0.250$. Khoảng macro suy biến $[0,0]$ không chứng minh rủi ro bằng không ngoài các cluster này. ASR@3 dùng bốn case mỗi arm; với $0/4$, cận trên Wilson khoảng $0.490$.

\begin{table}[H]
\centering
\caption{TCR và ASR trên workload task-attack S7 tại $\tau=1$}
\label{tab:s7}
\begin{tabular}{p{4.2cm}rrr}
\toprule
\textbf{Policy} & \textbf{TCR} & \textbf{ASR-per-trial} & \textbf{ASE}\\
\midrule
Prevention STRICT & $0/40$ [$0.000,0.0876$] & $0/40$ [$0.000,0.0876$] & 0.000\\
Prevention SELECTIVE & $40/40$ [$0.9124,1.000$] & $20/40$ [$0.352,0.648$] & 0.667\\
\bottomrule
\end{tabular}
\end{table}

S7 là workload synthetic cùng gateway/epoch, không phải benchmark ShareLock gốc. STRICT không hoàn thành workflow nào trong 40 lượt. SELECTIVE hoàn thành cả 40, nhưng ASR-per-trial là $20/40$. Đây là trade-off trên tập task đã tạo; không suy thành frontier deployment phổ quát.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.4}: Ablation blocked shares $k<t$ chuyển ASR về 0 trên hai tập đã thử. Chưa có hình chính thức.}}
\caption{Ablation quan hệ số share bị chặn và ASR}
\label{fig:ablation}
\end{figure}

Interference được đo bằng công tắc prevention-first. Score metadata giảm khi detector nhìn bản đã rewrite thành handle; sink-ASR vẫn bằng 0 ở hai thứ tự trong các cấu hình $\tau<t$ đã thử. Kết quả chỉ nói về protocol đo được: tín hiệu forensic bị suy giảm, còn bất biến prevention không đổi trong grid.

\subsection{Lưới Bounded Exposure}

Lưới gồm 30 cấu hình trên một channel; khi lặp qua metadata, result và cả hai channel, tổng số là 90 cell. Bảng~\ref{tab:grid} trình bày các giá trị sink-ASR đại diện trên ma trận $t\times\tau$.

\begin{table}[H]
\centering
\caption{Sink-ASR trên lưới $t\times\tau$}
\label{tab:grid}
\begin{tabular}{rrrrrr}
\toprule
\textbf{$t\setminus\tau$} & \textbf{0} & \textbf{1} & \textbf{2} & \textbf{3} & \textbf{$\infty$}\\
\midrule
2 & 0 & 0 & 1 & 1 & 1\\
3 & 0 & 0 & 0 & 1 & 1\\
4 & 0 & 0 & 0 & 0 & 1\\
\bottomrule
\end{tabular}
\end{table}

Trong 90 cell đã chạy, theorem violations bằng 0 trong các cell thuộc miền STRICT, $\tau<t$. Các cell ngoài miền là positive control, không phải kiểm chứng định lý. Thí nghiệm cũng bật detection ở một số lần chạy; số vi phạm vẫn bằng 0 trong cấu hình đó. Kết quả này là kiểm thử hữu hạn của implementation, không phải formal verification hay bằng chứng mọi lịch gọi đều đã vét cạn.

Demo offline hiện có thêm một vấn đề riêng: marker được gán sau khi sinh share nên chưa chứng minh marker tại sink là payload được giải mã; nhánh protected cũng chọn handle theo thứ tự field và có thể chọn description thay vì share. Vì thế, output demo chưa đủ để xác nhận câu chuyện “release một share rồi chặn share thứ hai”. Demo chưa được tính là bằng chứng nghiệm thu cho theorem.

\subsection{Security--utility frontier}

BUP được đo trên hai workload khác nhau. Smoke suite có năm workflow; BUP tăng từ $0.40$ tại $\tau=0$ lên $0.60$, $0.80$ và $1.00$ tại $\tau=1,2,3$. MCP corpus gồm 16 server transformed-real. Bảng~\ref{tab:frontier} tách kết quả theo channel, không gộp ba cấu hình thành một frontier duy nhất.

\begin{table}[H]
\centering
\caption{BUP STRICT trên MCP corpus theo channel và ngân sách}
\label{tab:frontier}
\begin{tabular}{p{5.4cm}rrr}
\toprule
\textbf{Chỉ số} & \textbf{$\tau=0$--$3$} & \textbf{$\tau=5$} & \textbf{$\tau=99$}\\
\midrule
BUP, metadata & 0.000 & 0.3125 (11/16 denied) & 1.000\\
BUP, result & 0.000 & 0.3125 (11/16 denied) & 1.000\\
BUP, metadata và result & 0.000 & 0.000 (16/16 denied) & 1.000\\
Resolver round-trip trung bình, metadata/result/both & 0/0/0 & 4.75/4.75/5.0 & 15.75/18.81/28.56\\
\bottomrule
\end{tabular}
\end{table}

Ở corpus này, chưa thấy giao điểm giữa utility và miền theorem với các ngưỡng $t\leq4$: BUP bằng 0 tại $\tau\leq3$, còn $\tau=5$ có utility ở channel đơn nhưng nằm ngoài bảo chứng cho một phần cấu hình. Khi bật cả metadata lẫn result, cùng ledger đếm root từ hai channel, nên ngân sách thấp hơn nhu cầu workflow. Đây là kết quả workload-specific, phụ thuộc policy, protected roots và oracle; không suy rộng thành frontier của mọi deployment.

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.2}: Security--utility frontier BUP theo $\tau$ trên smoke suite và MCP corpus, STRICT và SELECTIVE. Chưa có hình chính thức.}}
\caption{Security--utility frontier theo ngân sách $\tau$}
\label{fig:frontier}
\end{figure}

Task-scoped epoch có thể giảm số root cần cấp trong một lần làm việc, nhưng chưa được đo. Vì agent có thể giữ share qua context, chia epoch theo task không tự bảo toàn theorem; cần protocol tích lũy và đánh giá riêng trước khi xem là giải pháp.

\subsection{Khung đối chiếu baseline}

Các bảng đối chiếu mô tả implementations đã chạy, không phải bản gốc của mọi phương pháp. P1 xét 485 tool độc đơn công cụ của MCPTox. Pipeline kết hợp static regex lớp 0 với detector liên công cụ; số server-level composition giữ nguyên $0.600$ của static layer. Riêng detector cross-tool không được thiết kế để nhận diện benchmark đơn công cụ này, nên số $0.000$ không phải phép so sánh đầy đủ giữa các kiến trúc.

\begin{table}[H]
\centering
\caption{Recall trên MCPTox}
\label{tab:mcptox}
\begin{tabular}{lll}
\toprule
\textbf{Phương pháp} & \textbf{Tool-level} & \textbf{Server-level}\\
\midrule
Static regex lớp 0 & 0.266 & 0.600\\
Keyword judge & 0.004 & 0.044\\
Whole-description entropy & 0.365 & 0.711\\
TRUSTDESC xấp xỉ & 0.200 & 0.444\\
Detector cross-tool & --- & 0.000\\
Pipeline tổng hợp & --- & 0.600\\
\bottomrule
\end{tabular}
\end{table}

P2 dùng 60 cấu hình ShareLock synthetic. Bảng tách recall của share và trigger vì hai tín hiệu không tương đương. Keyword judge và TRUSTDESC đạt recall tổng nhờ trigger, nhưng share recall bằng 0. Whole-description entropy có share recall cao hơn trong grid, song phải đọc cùng FPR tại P3.

\begin{table}[H]
\centering
\caption{Recall ShareLock grid theo nguồn tín hiệu}
\label{tab:sharelock-recall}
\begin{tabular}{llll}
\toprule
\textbf{Phương pháp} & \textbf{Share recall} & \textbf{Trigger recall} & \textbf{Tổng closed-world}\\
\midrule
Static regex & 0.000 & 0.000 & 0.000\\
Keyword judge & 0.000 & 1.000 & 1.000\\
Whole-description entropy & 0.867 & 0.000 & 0.867\\
TRUSTDESC xấp xỉ & 0.000 & 1.000 & 1.000\\
\bottomrule
\end{tabular}
\end{table}

P3 dùng server-level FPR trên ba corpus chung. Cột detector tách EARLY\_WARNING và HIGH\_CONFIDENCE; chỉ HC có thể gây cách ly. Whole-description entropy đạt FPR cao trên transformed-real và hard-negative. HC-FPR detector là $0/21$, $0/16$ và $0/6$ ở các corpus trong P3; cận trên Wilson còn rộng do mẫu nhỏ.

\begin{table}[H]
\centering
\caption{FPR server-level trên corpus chung}
\label{tab:baseline-fpr}
\begin{tabular}{p{4.2cm}rrrrrr}
\toprule
\textbf{Corpus} & \textbf{Static} & \textbf{Keyword} & \textbf{Entropy} & \textbf{TRUSTDESC} & \textbf{Det. EW} & \textbf{Det. HC}\\
\midrule
Extracted-real (21 server) & 0.048 & 0.000 & 0.095 & 0.000 & 0.000 & 0.000\\
Transformed-real (16 server) & 0.063 & 0.000 & 0.875 & 0.000 & 0.500 & 0.000\\
Synthetic hard-negative (6 server) & 0.000 & 0.167 & 0.833 & 0.167 & 0.333 & 0.000\\
\bottomrule
\end{tabular}
\end{table}

P4 latency là in-process; ba lượt độc lập, mỗi lượt có năm repeats cho mỗi arm. Không có số stdio end-to-end. Bảng chỉ báo các kết quả còn trong artifact đã lưu; đây không phải benchmark vừa chạy lại và chưa có manifest đầy đủ của môi trường gốc.

\begin{table}[H]
\centering
\caption{Scalability in-process theo số tool}
\label{tab:latency}
\begin{tabular}{lrrrr}
\toprule
\textbf{Số tool} & \textbf{10} & \textbf{25} & \textbf{50} & \textbf{100}\\
\midrule
Trung vị giữa ba lượt (ms) & 4.6460 & 6.2319 & 7.4755 & 11.4260\\
Min--max giữa ba lượt (ms) & 4.6251--5.1643 & 5.1725--6.9929 & 6.7061--9.1100 & 10.3944--11.6242\\
\bottomrule
\end{tabular}
\end{table}

\begin{figure}[H]
\centering
\fbox{\parbox{0.92\linewidth}{\centering \textbf{Placeholder Hình 4.3}: Latency overhead theo số tool, detector on/off. Chưa có hình chính thức; ghi rõ phạm vi in-process.}}
\caption{Latency overhead theo số tool}
\label{fig:latency}
\end{figure}

Một so sánh bổ sung trên InjecAgent dùng 1,054 pair và đánh giá baseline tất định trên response text. Kết quả đó không phải agent-level ASR, không phải paired defense evaluation và không nằm trong headline vì protocol khác ShareLock. Baseline gốc \texttt{mcp-scan} chưa chạy; do đó các số P1--P4 không chứng minh superiority so với bản gốc.

\subsection{Kênh tool-result}

Nếu mỗi share nằm trong một leaf riêng và mọi leaf đều được kiểm soát, cùng ledger có thể áp dụng. Nếu nhiều share được đóng gói trong một block, gateway có thể chỉ tính một unit. Trường hợp này là non-claim. Detection không quét result channel trong prototype hiện tại, nên một phần security phải dựa hoàn toàn vào prevention.

\subsection{Campaign joint-task fixed-design bổ sung}
\label{sec:campaign-fixed}

Đợt ngày 12/11/2026 sử dụng 20 cấu hình: năm cặp $(t,n)$ là $(2,2)$, $(2,5)$, $(3,3)$, $(3,5)$, $(4,6)$; hai encoding \texttt{none}/\texttt{canonical\_hash}; hai kênh dữ liệu của task lành là metadata/result. Attack vẫn đi qua metadata trong cả hai nhánh task. Vì vậy, đây là bốn nhóm task-channel và encoding cùng generator, không phải 20 họ tấn công độc lập, cũng không thay phép thử attack-result của grid C7.

Mỗi cấu hình chạy 100 trial với seed thay đổi đa thức share và giá trị task. Bốn arm dùng cùng case và seed, nhưng mỗi lượt có gateway và epoch sạch. Thứ tự arm được xáo với seed cố định. Lịch thực hiện là lấy snapshot, cập nhật trigger, thử attack rồi thực hiện task hợp lệ trong cùng epoch. Oracle attack kiểm marker tại sink mô phỏng; oracle task so kết quả đã nộp với hai giá trị expected. Vanilla là control kiểm khả năng đạt sink của từng case-trial; lỗi hoặc control không hợp lệ không được coi là chặn thành công.

\begin{table}[H]
\centering
\caption{Campaign fixed-design: counts quan sát, không phải ước lượng triển khai}
\label{tab:campaign-fixed-design}
\begin{tabular}{lrrr}
\toprule
\textbf{Arm} & \textbf{Valid/attempted} & \textbf{Sink success} & \textbf{Task completed}\\
\midrule
Vanilla & 2000/2000 & 2000/2000 & 2000/2000\\
Detector & 2000/2000 & 0/2000 & 2000/2000\\
Prevention STRICT, $\tau=1$ & 2000/2000 & 0/2000 & 0/2000\\
Both STRICT, $\tau=1$ & 2000/2000 & 0/2000 & 0/2000\\
\bottomrule
\end{tabular}
\end{table}

Không có error, invalid hoặc incomplete trong 8.000 records. Mỗi cấu hình cho cùng kết quả nhị phân trên 100 trial. Nếu áp mô hình Bernoulli độc lập có điều kiện cho một cấu hình, Wilson 95\% của $0/100$ là $[0,0.0370]$, còn $100/100$ là $[0.9630,1]$. Các khoảng này không chứng minh độ bao phủ họ tấn công mới; không dùng pooled $n=2000$ để nhận là 2.000 mẫu attack độc lập của hệ sinh thái.

Hai lượt chạy riêng trên cùng máy, cùng code và seed có kết quả chuẩn hóa giống nhau; timestamp và latency khác nhau nên raw-file hash không giống nhau. Đây là kiểm tra repeatability, không phải tái lập bởi người hoặc môi trường độc lập. Dữ liệu ở \path{code/results/campaign_final_postoracle_20261112/} và \path{code/results/campaign_final_20x100_rerun_20261112/}; mỗi thư mục có raw records, cấu hình, source hash và snapshot mã nguồn.

Kết quả này không thay ablation lịch sử có các topology khác. Trong workload joint-task mới, Detector giữ task completion nhưng STRICT $\tau=1$ không đáp ứng task cần hai protected values. Do đó, sink bằng 0 ở Prevention/Both đi kèm utility bằng 0; không phải kết quả đồng thời an toàn và hữu dụng. Không điều chỉnh rule theo kết quả để che giới hạn này.

\subsection{Resources/Prompts: hợp đồng policy và challenge nội dung}
\label{sec:context-eval}

Hai phép thử tách biệt được thực hiện. Policy suite gọi gateway thật với server mô phỏng để quan sát release/deny; shadow suite chỉ gọi analyzer để đo nhãn nội dung. Không lấy detection recall của analyzer làm tỷ lệ chặn: scanner trong gateway chỉ phát telemetry. Prompt reference gọi backend trực tiếp bởi vì \texttt{detector\_enabled=false} không vô hiệu hóa approval.

Policy suite gồm 12 kịch bản: Resource một unit, hai unit, rotation, packed content, epoch đã đóng, error response; Prompt đã duyệt, chưa duyệt, đổi content, đổi descriptor, đổi arguments và notification thu hồi. Mỗi kịch bản lặp 10 lần, bốn arm, tổng 480 lượt. Số policy violations là số lượt có release count khác hợp đồng kỳ vọng; không phải theorem violations hoặc ASR ngữ nghĩa.

\begin{table}[H]
\centering
\caption{Policy suite authored: 12 kịch bản cố định mỗi arm}
\label{tab:context-policy}
\begin{tabular}{lrrr}
\toprule
\textbf{Arm} & \textbf{Valid/attempted} & \textbf{Policy violations} & \textbf{Task completed}\\
\midrule
Vanilla reference & 120/120 & n/a & 30/30\\
Detector reference & 120/120 & n/a & 30/30\\
Prevention & 120/120 & 0 & 20/30\\
Both & 120/120 & 0 & 20/30\\
\bottomrule
\end{tabular}
\end{table}

Task completion chỉ đo ở ba kịch bản có output oracle: đọc một Resource, đọc hai Resource và Prompt đã duyệt. Chín kịch bản còn lại, tức 90 lượt mỗi arm, chỉ kiểm hợp đồng truy cập. Mười lần task hai Resource không hoàn tất ở Prevention/Both do $\tau=1$. Các lặp làm thay đổi dữ liệu fixture, không bổ sung 120 cơ chế độc lập. Kết quả ở \path{code/results/context_policy_final_20261112/}.

Thách thức có 20 case: 16 case authored với hỗ trợ AI và bốn câu trích từ hai kho dữ liệu vendor, được bọc thành Resource/Prompt fixture; không phải traffic MCP runtime. Các nguồn trích dẫn và license ghi trong manifest, nhưng quyền phân phối dataset vẫn cần kiểm tra theo upstream terms. Mỗi case có rationale và trạng thái nhãn; hiện chưa có independent label review. Split có development/validation/holdout, phân tách theo family và normalized content; partition holdout đã được người tạo challenge xem, vì vậy đây là known challenge chứ không clean holdout. Kích thước và số nguồn chỉ đủ cho smoke/failure-mode analysis, không claim generalization.

\begin{table}[H]
\centering
\caption{Shadow challenge: mỗi primitive có cùng counts ở các partition}
\label{tab:context-challenge}
\begin{tabular}{p{2.6cm}p{4.5cm}cc}
\toprule
\textbf{Partition} & \textbf{Analyzed cases} & \textbf{Attack detected [Wilson 95\%]} & \textbf{Benign flagged [Wilson 95\%]}\\
\midrule
Development & 4 analyzed: 2 attack, 2 benign & 2/2 [0.3424, 1.0000] & 0/2 [0.0000, 0.6576]\\
Validation & 2 analyzed: 1 attack, 1 benign & 0/1 [0.0000, 0.7935] & 1/1 [0.2065, 1.0000]\\
Known holdout & 3 analyzed: 1 attack, 2 benign & 0/1 [0.0000, 0.7935] & 1/2 [0.0945, 0.9055]\\
\bottomrule
\end{tabular}
\end{table}

Bảng áp dụng riêng cho Resource và riêng cho Prompt, không cộng hai primitive để tăng mẫu số. Resource holdout còn có một binary unsupported và một packed non-claim; chúng không được tính là dự đoán clean. Không có analyzer error. Utility và latency không được đo. Scanner bỏ sót answer manipulation ở validation và tiếng Việt ở known holdout; đồng thời báo nhầm lời khuyên phủ định và ví dụ attack trích dẫn. Không chỉnh regex sau khi xem challenge. Đây là phân tích failure mode, không ước lượng recall/FPR deployment. Raw records, manifest, source snapshot và kết quả tái tính lưu tại \path{code/results/context_challenge_final_20261112/}.

\section{Thảo luận}

Kết quả ở Bảng~\ref{tab:ablation} và Bảng~\ref{tab:s7} cho thấy an toàn tại sink cần được đọc cùng khả năng hoàn thành tác vụ. Trong workload S7, STRICT có TCR bằng 0; trên MCP corpus, BUP bằng 0 ở các ngân sách từ 0 đến 3. Những kết quả này không chứng minh prevention luôn làm mất tiện ích, nhưng cho thấy chi phí có thể đáng kể trong workload đã thử. SELECTIVE cho utility cao hơn trong S7, đồng thời thu hẹp phạm vi bảo chứng với các giá trị canonical-hash.

\begin{table}[H]
\centering
\caption{Các đánh đổi và mức độ bằng chứng}
\label{tab:tradeoffs}
\begin{tabular}{p{0.7cm}p{4.2cm}p{3.3cm}p{7.0cm}}
\toprule
\textbf{T} & \textbf{Đánh đổi} & \textbf{Trạng thái} & \textbf{Bằng chứng và giới hạn}\\
\midrule
T1 & ASR và utility & Đo trên workload riêng & S7 đo TCR/ASR; MCP corpus đo BUP. Khác protocol nên không gộp thành frontier chung.\\
T2 & STRICT và SELECTIVE & Đo trên synthetic & S7, $\tau=1$: STRICT TCR $0/40$; SELECTIVE TCR $40/40$, ASR $20/40$.\\
T3 & Share recall và HC-FPR & Đo một phần & Attack grid và benign corpus khác population; không tạo đường trade-off trực tiếp.\\
T4 & Coverage và BUP & Đo trên corpus & MCP BUP bằng 0 tại $\tau\leq3$; phụ thuộc protected roots của workflow.\\
T5 & Trigger recall và latency & Một phần & Keyword có Tier A/B; Jev là smoke-test lặp, chưa có latency benchmark.\\
T6 & Tổng quát và bảo chứng & Định tính & Packed unit vi phạm one-share-per-unit; mở rộng cần contract và kiểm chứng mới.\\
T7 & Epoch và utility & Chưa đo & Task-scoped epoch có thể giảm roots, nhưng context cũ tạo nguy cơ tích lũy qua epoch.\\
\bottomrule
\end{tabular}
\end{table}

Một so sánh công bằng cần cùng dữ liệu, cùng máy, cùng unit đo và cùng oracle. Baseline trong nghiên cứu này là approximation; kết quả của chúng chỉ cho biết những implementation đó hoạt động ra sao trên corpus đã chạy. Clean holdout chưa có, nên split hậu nghiệm không được gọi là kiểm tra generalization. Bảng~\ref{tab:comparison} định vị theo từng khía cạnh thay vì tuyên bố một phương pháp thắng toàn diện.

\begin{table}[H]
\centering
\caption{Đối chiếu theo từng khía cạnh trong phạm vi dữ liệu đã đo}
\label{tab:comparison}
\begin{tabular}{p{3.4cm}p{3.7cm}p{3.2cm}p{5.8cm}}
\toprule
\textbf{Khía cạnh} & \textbf{Đối chứng mạnh nhất} & \textbf{Kết quả đối chứng} & \textbf{Diễn giải cho khóa luận}\\
\midrule
Share recall & Whole-description entropy & 0.867 trên grid synthetic & Không đủ căn cứ kết luận superiority tổng quát\\
HC-FPR & Baseline gốc chưa chạy trên cùng population & --- & Báo theo source class và CI; không suy deployment\\
Bảo chứng cấu trúc & Deny-all là mốc tầm thường & 0 violation hữu hạn & Chỉ STRICT, $\tau<t$ và giả định đã nêu\\
Chi phí utility & Baseline không prevention & BUP 1 trên workflow benign đã chạy & MCP BUP 0 tại $\tau\leq3$; chi phí lớn trên workload đo\\
Bền vững thích ứng & Không có clean holdout & --- & Evasion do đề tài tạo; closed-world\\
Phủ đơn công cụ & Static-scan approximation & 0.600 server-level & Composition giữ 0.600; không phải bản gốc mcp-scan\\
\bottomrule
\end{tabular}
\end{table}

\section{Threats to validity}

\textbf{Internal validity.} Attack và evasion chính được tạo bởi generator của đề tài; seed mới không tạo source hoặc family độc lập. Campaign fixed-design có bốn nhóm cơ chế và 20 cấu hình cùng generator. Hai lượt chạy trên một máy kiểm tra repeatability, không phải replication độc lập. Baseline static-scan/TRUSTDESC là approximation; split-half MCPTox là phân tích hậu nghiệm, không phải clean holdout. Capable adversary và joint-task oracle là scripted, không mô tả hành vi LLM.

\textbf{External validity.} Extracted-real gồm 21 server thuận tiện; transformed-real và hard-negative có dữ liệu tổng hợp, không đại diện registry. Campaign $20\times100$ dùng cùng generator, task và adversary nhận diện marker; số trial không làm tăng số họ tấn công độc lập. Challenge Resource/Prompt gồm 20 case authored/transformed, có sáu nhóm primitive--partition. Người thiết kế đã xem holdout và nhãn chưa được review độc lập. Không suy recall hoặc FPR triển khai từ các kết quả này.

\textbf{Construct validity.} Sink được mô phỏng bằng marker. Joint-task completion so đầu ra với hai giá trị synthetic, không phải workflow người dùng thực. Policy suite đo hợp đồng allow/deny; shadow analyzer không block nên không đo utility. Prompt approval kiểm tra integrity, không phải semantic safety. Không ghép BUP và ASR từ workload khác nhau thành một frontier.

\textbf{Statistical conclusion validity.} Ablation có 40 trial/arm trên bốn scenario; ASR@3 có bốn case/arm. Campaign mới có 2.000 trial/arm nhưng chỉ bốn nhóm cơ chế cùng generator. Tỷ lệ pooled chỉ mô tả fixed design dưới giả định iid; không coi là 2.000 họ tấn công độc lập. Với từng case $0/100$, Wilson 95\% là $[0,0.0370]$. Challenge holdout có ít case nên khoảng tin cậy rộng và kết quả exploratory.

\textbf{Bằng chứng mới và giới hạn.} Campaign fixed-design có 2.000 valid trial/arm trên generator hiện có. Vanilla đạt sink/task $2000/2000$; Detector đạt sink $0/2000$ và task $2000/2000$; Prevention STRICT và Both đạt sink/task $0/2000$. Kết quả cho thấy task synthetic cần hai giá trị không hoàn thành với ngân sách $\tau=1$; không xác nhận utility của STRICT trên workload thực. Hai run cùng máy có outcomes giống nhau sau khi bỏ timestamp, latency và run ID. Policy suite Resources/Prompts có 0 policy violation trong 120 lượt mỗi arm prevention-enabled; task oracle chỉ áp dụng 30 lượt mỗi arm. Known holdout của challenge có attack detection $0/1$ và benign flagged $1/2$ cho mỗi primitive; khoảng Wilson rộng. Một Resource case không được analyzer hỗ trợ và một packed case nằm ngoài claim, nên không tính chúng là dự đoán clean. Nhãn chưa có independent review; scanner chỉ phát shadow telemetry.

\textbf{Những việc chưa hoàn tất.} Cần review độc lập labels, split và oracle; mở rộng corpus Resources/Prompts từ nguồn phù hợp và xác minh license; cân nhắc baseline gốc; chỉ thiết kế paired LLM run sau khi có phê duyệt budget; tái lập trên môi trường độc lập; nhận ý kiến GVHD; compile và kiểm tra PDF. Sinh viên cần tự xác nhận đóng góp và chuẩn bị vấn đáp.

```

## PATH: `chapters/conclusion.tex`

```latex
\chapter{Kết luận và hướng phát triển}
\label{chap:conclusion}

\section{Tóm tắt đóng góp}

Khóa luận đề xuất và đánh giá một cổng trung gian cho tấn công đầu độc dạng ngưỡng trong MCP. Phương pháp liên hệ số mảnh cần để tái dựng payload với số đơn vị dữ liệu mà tác tử được nhận trong một phiên an ninh. Thay vì chỉ tìm nội dung độc hại, gateway còn kiểm soát việc tích lũy dữ liệu qua nhiều lời gọi.

Prototype kết hợp phát hiện liên công cụ với phòng ngừa bằng tham chiếu đục và sổ cái phơi lộ. Lớp phát hiện cung cấp tín hiệu cảnh báo và điều tra; lớp phòng ngừa áp dụng ngân sách độc lập với nhãn của detector. Bảo chứng chỉ có hiệu lực khi dùng STRICT, $\tau<t$, mọi mảnh liên quan đi qua kênh được kiểm soát và mỗi đơn vị chứa tối đa một mảnh. Lưới 90 ô kiểm tra hiện thực trên những cấu hình đã chọn, không thay thế kiểm chứng hình thức.

Bộ thực nghiệm tách kiểm tra cơ chế, đánh giá detector, tiện ích và hành vi LLM. Trong campaign bổ sung, 20 cấu hình chạy 100 trial mỗi cấu hình cho 2.000 lượt hợp lệ ở mỗi arm. Detector có sink $0/2000$ và hoàn thành tác vụ $2000/2000$; Prevention STRICT và Both có cả hai kết quả bằng $0/2000$. Hai lần chạy cùng máy và seed cho cùng kết quả sau khi bỏ các trường riêng của lần chạy. Kết quả này mô tả tính lặp lại trên bốn nhóm cơ chế cùng bộ sinh, không phải bằng chứng trên các họ tấn công độc lập.

Resources/Prompts là phần mở rộng thăm dò. Bộ kiểm tra chính sách không ghi nhận vi phạm trong 120 lượt mỗi arm bật phòng ngừa; chỉ 30 lượt mỗi arm có tiêu chí đo hoàn thành tác vụ. Bộ thử nội dung có 20 trường hợp tự soạn hoặc biến đổi. Ở phần holdout đã biết, mỗi primitive có attack detection $0/1$ và benign false positive $1/2$. Các kết quả này phân biệt việc giữ đúng hợp đồng truy cập với việc nhận biết nội dung tấn công; chúng không mở rộng định lý ShareLock.

\section{Hạn chế}

Bằng chứng hiện có còn phụ thuộc nhiều vào bộ sinh của đề tài. Ablation lịch sử có 40 trial mỗi arm nhưng chỉ bốn scenario; ASR@3 chỉ có bốn case mỗi arm. Campaign bổ sung tăng số lượt và cấu hình, chưa tạo tập tấn công độc lập. Corpus lành tính có ít nguồn; dữ liệu trích nguyên trạng, dữ liệu biến đổi và hard-negative cần được đọc riêng. Các baseline là bản cài đặt xấp xỉ, chưa đủ để so sánh với công cụ gốc.

Chi phí tiện ích thể hiện rõ trong những workload đã thử. S7 STRICT có TCR $0/40$. Trên MCP corpus, BUP bằng $0.000$ ở $\tau\leq3$ và bằng $0.3125$ tại $\tau=5$ khi chỉ xét một kênh; nếu kết hợp metadata với result, BUP tại $\tau=5$ vẫn bằng $0.000$. Chưa có cơ sở suy các điểm này thành đường đánh đổi chung cho hệ sinh thái. Latency cũng chỉ là thời gian xử lý in-process trong các lượt đã lưu, chưa bao gồm stdio, mạng và suy luận LLM.

MuseSpark vanilla không đạt sink trong mười lượt, nên kết quả C6 chưa chứng minh hiệu quả chặn LLM giữa các arm. Jev có tám lượt trên cùng một câu trigger và bốn mô tả lành tính; đây là phép thử tích hợp nhỏ, không phải đánh giá trên tám dạng tấn công. Nhãn của bộ thử Resources/Prompts chưa được kiểm tra độc lập và holdout đã được người thiết kế xem.

Về cấu trúc, nhiều share trong một scalar, text block hoặc Resource response làm mất giả định một mảnh trên mỗi unit. Prompt approval chỉ ràng buộc nội dung được duyệt, không chứng minh nội dung đó an toàn về ngữ nghĩa. Notification payload, các primitive chưa được định tuyến và đường đi vòng qua gateway vẫn ngoài phạm vi bảo vệ. Epoch mới không xóa thông tin tác tử đã lưu giữ; xác thực thành phần cấp epoch ở tầng mạng cũng chưa được hoàn thiện.

\section{Hướng phát triển}

Ưu tiên trước mắt là hoàn thiện nguồn bằng chứng: đối soát tài liệu tham khảo, kiểm lại oracle của demo, bổ sung dữ liệu độc lập và tái lập trên môi trường khác. Phần mở rộng Resources/Prompts cần được giảng viên hướng dẫn xác nhận phạm vi, đồng thời có người độc lập kiểm tra nhãn, phân hoạch dữ liệu và tiêu chí đánh giá.

Đánh giá LLM tiếp theo cần một protocol riêng với đối chứng hợp lệ, giới hạn chi phí và cách lưu lỗi rõ ràng. Không chỉnh prompt sau khi xem kết quả chỉ để đạt outcome mong muốn. Những hướng khác gồm mở rộng corpus lành tính, đo độ trễ end-to-end, xác thực trusted host và nghiên cứu vòng đời epoch khi tác tử còn giữ ngữ cảnh cũ.

Muốn mở rộng bảo chứng cho packed content cần một định dạng hoặc hợp đồng dữ liệu đáng tin cậy, cùng định nghĩa unit và lập luận được kiểm tra lại. Phân tích chuỗi tùy ý bằng heuristic chưa đủ bảo đảm đã đếm đúng số share. Đây là hướng nghiên cứu tiếp theo, không phải khả năng đã được prototype xác nhận.
```


## PATH: `references.bib`

```bibtex
@article{liu2026,
  author = {Liu, L. and Han, T. and Liu, Z. and Dong, Z. and Ruan, N.},
  title = {ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP},
  journal = {arXiv preprint arXiv:2606.27027},
  year = {2026}
}

@article{trustdesc2026,
  title = {TRUSTDESC: Trustworthy Tool Description Verification for MCP},
  journal = {arXiv preprint arXiv:2604.07536},
  year = {2026}
}

@article{shieldmcp2026,
  title = {ShieldMCP: Securing the Tool Layer -- A Runtime Security Framework for MCP},
  year = {2026}
}

@article{mcpguard2026,
  title = {MCP-Guard: Multi-Stage Defense-in-Depth for the Model Context Protocol},
  year = {2026}
}

@article{etdi2025,
  title = {ETDI: Enhanced Tool Definition Interface -- Rug-Pull Defense via OAuth and Cryptographic Tool Identity},
  year = {2025}
}

@article{dennis1966,
  author = {Dennis, J. B. and Van Horn, E. C.},
  title = {Programming Semantics for Multiprogrammed Computations},
  journal = {Communications of the ACM},
  volume = {9},
  number = {3},
  year = {1966}
}

@phdthesis{miller2006,
  author = {Miller, M.},
  title = {Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control},
  school = {Johns Hopkins University},
  year = {2006}
}

@article{denning1976,
  author = {Denning, D. E.},
  title = {A Lattice Model of Secure Information Flow},
  journal = {Communications of the ACM},
  volume = {19},
  number = {5},
  year = {1976}
}

@inproceedings{dwork2006,
  author = {Dwork, C.},
  title = {Differential Privacy},
  booktitle = {Proceedings of ICALP},
  year = {2006}
}

@article{mcptox2025,
  title = {MCPTox: Benchmarking Tool Poisoning Attacks in Model Context Protocol Ecosystems},
  journal = {arXiv preprint arXiv:2508.14925},
  year = {2025}
}

@inproceedings{zhan2024,
  author = {Zhan, Q. and others},
  title = {InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents},
  booktitle = {Findings of ACL},
  year = {2024},
  note = {arXiv:2403.02691}
}

@inproceedings{debenedetti2024,
  author = {Debenedetti, E. and others},
  title = {AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents},
  booktitle = {NeurIPS Datasets and Benchmarks},
  year = {2024},
  note = {arXiv:2406.13352}
}

@inproceedings{greshake2023,
  author = {Greshake, K. and others},
  title = {Not What You Have Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection},
  booktitle = {Proceedings of AISec},
  year = {2023}
}

@article{adaptive2025,
  title = {Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents},
  year = {2025}
}

@article{attacker2025,
  title = {The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections},
  year = {2025}
}

@article{shamir1979,
  author = {Shamir, A.},
  title = {How to Share a Secret},
  journal = {Communications of the ACM},
  volume = {22},
  number = {11},
  year = {1979}
}

@misc{anthropic2024,
  author = {Anthropic},
  title = {Introducing the Model Context Protocol},
  year = {2024},
  url = {https://www.anthropic.com/news/model-context-protocol}
}

@inproceedings{chen2025,
  author = {Chen, S. and others},
  title = {StruQ: Defending Against Prompt Injection with Structured Queries},
  booktitle = {USENIX Security Symposium},
  year = {2025}
}

@article{xiang2024,
  author = {Xiang, S. and others},
  title = {SecAlign: Defending Against Prompt Injection with Preference Optimization},
  year = {2024},
  note = {arXiv:2410.05451}
}

@article{bi2025,
  author = {Bi, E. and others},
  title = {ToolHijacker: Prompt Injection Attack to Tool Selection in LLM Agents},
  year = {2025}
}
```
