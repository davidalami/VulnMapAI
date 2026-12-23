import { createRoot } from "react-dom/client";
import "@xyflow/react/dist/style.css";
import "./kit/sds-tokens.css";
import "./kit/kit.css";
import "./workspace/workspace.css";
import "./engage/engage.css";
import "./report/report.css";
import { Shell } from "./workspace/Shell.tsx";

createRoot(document.getElementById("root")!).render(<Shell />);
